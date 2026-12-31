// In-memory cache of reverse-DNS results for the destination panel. Lookups never block a page for long: the rows on screen get a short
// time budget, everything else in the selection is resolved in the background at low concurrency. Per process; empty after a restart.
import type { DnsResult } from './flowDns.ts'

export interface DnsCacheOptions { resolve: (ip: string) => Promise<DnsResult>; now?: () => number; ttlSec?: number; failTtlSec?: number; max?: number; concurrency?: number }

export class DnsCache {
  private done = new Map<string, DnsResult>()
  private inflight = new Map<string, Promise<void>>()
  private queue: string[] = []
  private workers = 0
  private o: Required<DnsCacheOptions>
  constructor(o: DnsCacheOptions) { this.o = { now: () => Math.floor(Date.now() / 1000), ttlSec: 6 * 3600, failTtlSec: 300, max: 50_000, concurrency: 6, ...o } }

  /** A stored result that has not expired. Failures expire sooner so they are retried. */
  get(ip: string): DnsResult | undefined {
    const r = this.done.get(ip)
    if (!r) return undefined
    if (this.o.now() - r.at >= (r.status === 'failed' ? this.o.failTtlSec : this.o.ttlSec)) { this.done.delete(ip); return undefined }
    return r
  }

  private run(ip: string): Promise<void> {
    let p = this.inflight.get(ip)
    if (!p) {
      p = this.o.resolve(ip)
        .then((r) => {
          this.done.delete(ip); this.done.set(ip, r)
          if (this.done.size > this.o.max) this.done.delete(this.done.keys().next().value!) // oldest first
        })
        .catch((e) => console.warn(`dns lookup ${ip}:`, (e as Error).message))
        .finally(() => this.inflight.delete(ip))
      this.inflight.set(ip, p)
    }
    return p
  }

  /** Resolve these now, waiting at most `budgetMs`. Lookups that take longer still finish and are stored. */
  async now(ips: string[], budgetMs: number): Promise<void> {
    const missing = ips.filter((ip) => !this.get(ip))
    if (!missing.length) return
    let timer: NodeJS.Timeout | undefined
    await Promise.race([Promise.all(missing.map((ip) => this.run(ip))), new Promise<void>((r) => { timer = setTimeout(r, budgetMs) })])
    clearTimeout(timer)
  }

  /** Replace the background queue with the latest selection (most important first). */
  background(ips: string[]): void {
    this.queue = ips.filter((ip) => !this.get(ip) && !this.inflight.has(ip)).slice(0, this.o.max).reverse()
    while (this.workers < this.o.concurrency && this.queue.length) void this.worker()
  }

  private async worker() {
    this.workers++
    try {
      for (let ip = this.queue.pop(); ip !== undefined; ip = this.queue.pop()) if (!this.get(ip)) await this.run(ip)
    } finally { this.workers-- }
  }
}
