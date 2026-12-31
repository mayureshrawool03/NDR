// Keeps the official AWS IP range feed current and auditable.
//   NDR_AWS_RANGES=off                 no feed, no lookups: every public address reads "AWS range data unavailable (not checked)"
//   NDR_AWS_RANGES_URL                 https only; default https://ip-ranges.amazonaws.com/ip-ranges.json
//   NDR_AWS_RANGES_REFRESH_SEC         how often to fetch (default 21600 = 6 h; 900 .. 86400)
//   NDR_AWS_RANGES_STALE_SEC           the feed is "stale" when it could not be confirmed for this long (default 172800 = 48 h)
//   NDR_AWS_RANGES_TIMEOUT_SEC         fetch timeout (default 30)
//   NDR_AWS_RANGES_CACHE_DIR           where the last good copy is kept so a restart does not start empty (default: OS temp dir)
// A fetch that fails, is truncated, malformed, or older than the feed already in use never replaces it: the last good feed keeps answering and the
// status says when it was last confirmed. Staleness is measured from the last successful check, not from the feed's createDate.
import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseFeed, type AwsFeed, type FeedState, type ParseOptions } from './ranges.ts'

export const OFFICIAL_URL = 'https://ip-ranges.amazonaws.com/ip-ranges.json'
const MAX_BYTES = 25 * 1024 * 1024

export interface FeedConfig { enabled: boolean; url: string; refreshSec: number; staleSec: number; timeoutMs: number; cacheDir: string }
const bounded = (v: string | undefined, d: number, lo: number, hi: number) => { const n = Number(v); return Number.isFinite(n) && n >= lo && n <= hi ? n : d }
export function feedConfig(env: Record<string, string | undefined> = process.env): FeedConfig {
  const url = (env.NDR_AWS_RANGES_URL ?? '').trim() || OFFICIAL_URL
  if (!/^https:\/\//i.test(url)) throw new Error('NDR_AWS_RANGES_URL must be an https:// URL')
  return {
    enabled: (env.NDR_AWS_RANGES ?? 'on').trim().toLowerCase() !== 'off',
    url, refreshSec: bounded(env.NDR_AWS_RANGES_REFRESH_SEC, 21_600, 900, 86_400), staleSec: bounded(env.NDR_AWS_RANGES_STALE_SEC, 172_800, 3600, 30 * 86_400),
    timeoutMs: bounded(env.NDR_AWS_RANGES_TIMEOUT_SEC, 30, 2, 300) * 1000,
    cacheDir: (env.NDR_AWS_RANGES_CACHE_DIR ?? '').trim() || join(tmpdir(), 'ndr-aws-ip-ranges'),
  }
}

export interface FeedStatus {
  state: 'ok' | 'stale' | 'unavailable' | 'disabled'
  create_date: string | null; create_epoch: number | null; sync_token: string | null
  v4_prefixes: number; v6_prefixes: number
  last_checked_at: number | null          // last time the feed was successfully fetched (or confirmed unchanged)
  last_attempt_at: number | null; last_error: string | null
  loaded_from: 'network' | 'disk_cache' | null
  refresh_sec: number; stale_after_sec: number; source: string
}

export interface FeedDeps { fetch?: typeof fetch; now?: () => number; parse?: ParseOptions; readCache?: boolean; writeCache?: boolean }
type Listener = (e: { kind: 'updated' | 'failed'; status: FeedStatus; detail: string }) => void

/** Reads at most `max` bytes so a hostile or broken server cannot exhaust memory. */
async function readCapped(res: Response, max: number): Promise<string> {
  const len = Number(res.headers.get('content-length'))
  if (Number.isFinite(len) && len > max) throw new Error('feed is larger than the allowed size')
  if (!res.body) return await res.text()
  const reader = res.body.getReader(), chunks: Uint8Array[] = []
  let n = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    n += value.length
    if (n > max) { await reader.cancel(); throw new Error('feed is larger than the allowed size') }
    chunks.push(value)
  }
  return Buffer.concat(chunks).toString('utf8')
}

export class AwsFeedStore {
  private feed: AwsFeed | null = null
  private checkedAt: number | null = null
  private attemptAt: number | null = null
  private error: string | null = null
  private from: 'network' | 'disk_cache' | null = null
  private inflight: Promise<FeedStatus> | null = null
  private timer: NodeJS.Timeout | undefined
  private listeners: Listener[] = []
  readonly cfg: FeedConfig
  private d: Required<Pick<FeedDeps, 'now'>> & FeedDeps

  constructor(cfg: FeedConfig = feedConfig(), d: FeedDeps = {}) {
    this.cfg = cfg
    this.d = { now: () => Math.floor(Date.now() / 1000), readCache: true, writeCache: true, ...d }
  }
  onChange(l: Listener) { this.listeners.push(l) }
  private emit(kind: 'updated' | 'failed', detail: string) { for (const l of this.listeners) { try { l({ kind, status: this.status(), detail }) } catch (e) { console.warn('aws feed listener:', (e as Error).message) } } }

  /** What lookups use. `stale` is true when the feed could not be confirmed for longer than the stale limit. */
  state(): FeedState {
    if (!this.cfg.enabled || !this.feed) return { feed: null, stale: false }
    return { feed: this.feed, stale: this.d.now() - (this.checkedAt ?? 0) > this.cfg.staleSec }
  }

  status(): FeedStatus {
    const st = this.state()
    return {
      state: !this.cfg.enabled ? 'disabled' : !this.feed ? 'unavailable' : st.stale ? 'stale' : 'ok',
      create_date: this.feed?.create_date ?? null, create_epoch: this.feed?.create_epoch ?? null, sync_token: this.feed?.sync_token ?? null,
      v4_prefixes: this.feed?.v4_prefixes ?? 0, v6_prefixes: this.feed?.v6_prefixes ?? 0,
      last_checked_at: this.checkedAt, last_attempt_at: this.attemptAt, last_error: this.error, loaded_from: this.from,
      refresh_sec: this.cfg.refreshSec, stale_after_sec: this.cfg.staleSec, source: this.cfg.url,
    }
  }

  private cacheFile() { return join(this.cfg.cacheDir, 'ip-ranges.json') }

  /** Warm start from the last good copy. The copy is validated exactly like a download. */
  async loadCache(): Promise<boolean> {
    if (this.d.readCache === false) return false
    try {
      const w = JSON.parse(await readFile(this.cacheFile(), 'utf8'))
      const feed = parseFeed(w.feed, this.d.parse)
      const at = Number(w.checked_at)
      if (!Number.isFinite(at) || at <= 0 || at > this.d.now() + 300) throw new Error('cache has no valid check time')
      if (this.feed && this.feed.create_epoch >= feed.create_epoch) return false
      this.feed = feed; this.checkedAt = at; this.from = 'disk_cache'
      return true
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') console.warn('aws ip ranges: ignoring unusable cache:', (e as Error).message)
      return false
    }
  }
  private async saveCache(raw: string, checkedAt: number) {
    if (this.d.writeCache === false) return
    try {
      await mkdir(this.cfg.cacheDir, { recursive: true, mode: 0o700 })
      const tmp = `${this.cacheFile()}.${process.pid}.tmp`
      await writeFile(tmp, `{"checked_at":${checkedAt},"feed":${raw}}`, { mode: 0o600 })
      await rename(tmp, this.cacheFile())
    } catch (e) { console.warn('aws ip ranges: could not write cache:', (e as Error).message) }
  }

  /** One fetch. Concurrent callers share it. Never throws: a failure is recorded and the previous feed stays in use. */
  refresh(): Promise<FeedStatus> {
    if (!this.cfg.enabled) return Promise.resolve(this.status())
    return (this.inflight ??= this.fetchOnce().finally(() => { this.inflight = null }))
  }

  private async fetchOnce(): Promise<FeedStatus> {
    const at = this.d.now()
    this.attemptAt = at
    try {
      const res = await (this.d.fetch ?? fetch)(this.cfg.url, { signal: AbortSignal.timeout(this.cfg.timeoutMs), headers: { Accept: 'application/json', 'User-Agent': 'ndr-aws-range-check' } })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      if (res.url && !/^https:\/\//i.test(res.url)) throw new Error('redirected away from https')
      const text = await readCapped(res, MAX_BYTES)
      const feed = parseFeed(JSON.parse(text), this.d.parse)
      if (this.feed && feed.create_epoch < this.feed.create_epoch) throw new Error(`feed createDate ${feed.create_date} is older than the one in use (${this.feed.create_date}); kept the newer one`)
      const changed = !this.feed || this.feed.sync_token !== feed.sync_token || this.feed.create_date !== feed.create_date
      if (changed) { this.feed = feed; this.from = 'network'; await this.saveCache(text, at) }
      this.checkedAt = at; this.error = null
      const sha = createHash('sha256').update(text).digest('hex').slice(0, 16)
      if (changed) this.emit('updated', `feed ${feed.create_date} (syncToken ${feed.sync_token}), ${feed.v4_prefixes} IPv4 + ${feed.v6_prefixes} IPv6 prefixes, sha256:${sha}`)
    } catch (e) {
      const m = (e as Error)?.name === 'TimeoutError' ? 'timed out' : (e as Error).message
      this.error = m.slice(0, 300)
      console.warn('aws ip ranges: refresh failed:', this.error)
      this.emit('failed', this.error)
    }
    return this.status()
  }

  /** Load the cached copy, fetch now, then keep refreshing. A failed fetch is retried after 5 minutes instead of waiting for the full interval. */
  async start(): Promise<void> {
    if (!this.cfg.enabled) { console.log('aws ip ranges: disabled (NDR_AWS_RANGES=off)'); return }
    await this.loadCache()
    const cacheAge = this.checkedAt === null ? Infinity : this.d.now() - this.checkedAt
    const tick = async () => {
      const s = await this.refresh()
      this.timer = setTimeout(() => void tick(), (s.last_error ? Math.min(300, this.cfg.refreshSec) : this.cfg.refreshSec) * 1000)
      this.timer.unref()
    }
    // a fresh cache needs no immediate fetch; the first scheduled one is due when the cache reaches the refresh interval
    if (cacheAge < this.cfg.refreshSec) { this.timer = setTimeout(() => void tick(), (this.cfg.refreshSec - cacheAge) * 1000); this.timer.unref() } else void tick()
  }
  stop() { if (this.timer) clearTimeout(this.timer) }
}

let shared: AwsFeedStore | null = null
export const awsFeed = (): AwsFeedStore => (shared ??= new AwsFeedStore())
export const setAwsFeedForTests = (f: AwsFeedStore | null) => { shared = f }
