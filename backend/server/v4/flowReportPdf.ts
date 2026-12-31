// Layout of the Source -> Destination analysis report: A4 portrait, navy and teal. Dependency-free like pdf.ts, using the built-in
// Helvetica / Courier fonts. Pages are laid out first; the contents page and page numbers are filled in at the end.
import { deflateSync } from 'node:zlib'
import { RULES, TOP_PAIRS, reportDestinations, fmtInt, fmtPct, fmtShort, fmtUtc, type Agg, type Analysis, type Cell, type TableSpec } from './flowReport.ts'
import type { DnsReport, DnsResult } from './flowDns.ts'
import { MAPPING_WORDS, type PanelInventory } from './flowInventory.ts'

export interface ReportMeta { scopeLines: string[]; from: number; to: number; generated: number; table: string; filtered: boolean }

type RGB = [number, number, number]
const hex = (h: string): RGB => [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255) as RGB
const NAVY = hex('14365C'), TEAL = hex('0E8A8C'), AMBER = hex('B45F06'), INK = hex('17202A'), MUTED = hex('4A5663')
const RULE = hex('C9D2DC'), ZEBRA = hex('F3F6F9'), TINT = hex('E8EEF5'), TEALTINT = hex('E5F3F3'), WHITE: RGB = [1, 1, 1]

const PW = 595.28, PH = 841.89, MM = 72 / 25.4, LM = 17 * MM, CW = PW - 2 * LM, TOP = PH - 20 * MM, BOTTOM = 18 * MM

type Font = 'R' | 'B' | 'M'
const FONT_ID: Record<Font, string> = { R: 'F1', B: 'F2', M: 'F3' }
// advance widths (1/1000 em) of the standard fonts for ASCII 32..126; Courier is a flat 600
const W_R = '278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584'.split(',').map(Number)
const W_B = '278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584'.split(',').map(Number)
export const textWidth = (s: string, f: Font, size: number) => {
  if (f === 'M') return s.length * 0.6 * size
  const t = f === 'B' ? W_B : W_R
  let w = 0
  for (let i = 0; i < s.length; i++) w += t[s.charCodeAt(i) - 32] ?? 556
  return (w * size) / 1000
}

/** Greedy word wrap; a word wider than the line (long hostname, IPv6) is broken, preferably after . - : / */
export function wrap(s: string, f: Font, size: number, width: number): string[] {
  const out: string[] = []
  for (const para of s.split('\n')) {
    let line = ''
    for (const word of para.split(' ')) {
      const cand = line ? `${line} ${word}` : word
      if (textWidth(cand, f, size) <= width) { line = cand; continue }
      if (line) out.push(line)
      let rest = word
      while (textWidth(rest, f, size) > width && rest.length > 1) {
        let n = rest.length - 1
        while (n > 1 && textWidth(rest.slice(0, n), f, size) > width) n--
        let cut = n
        while (cut > n / 2 && !'.-:/'.includes(rest[cut - 1])) cut--
        if (!(cut > n / 2)) cut = n
        out.push(rest.slice(0, cut)); rest = rest.slice(cut)
      }
      line = rest
    }
    out.push(line)
  }
  return out
}

const lit = (s: string) => '(' + s.replace(/[–—]/g, '-').replace(/•/g, '\x95').replace(/[^\x20-\x7e\x95]/g, '?').replace(/([\\()])/g, '\\$1') + ')'
const n2 = (n: number) => String(Math.round(n * 100) / 100)
const rgb = (c: RGB) => c.map(n2).join(' ')

interface Line { text: string; font: Font; color?: RGB }
type Rich = Line[]

class Layout {
  pages: string[][] = []
  y = TOP
  toc: { level: number; text: string; page: number }[] = []
  private ops!: string[]
  constructor() { this.newPage() }
  newPage() { this.ops = []; this.pages.push(this.ops); this.y = TOP }
  need(h: number) { if (this.y - h < BOTTOM) this.newPage() }
  room() { return this.y - BOTTOM }
  gap(h: number) { this.y -= h }
  use(page: number) { this.ops = this.pages[page] }

  rect(x: number, y: number, w: number, h: number, c: RGB) { this.ops.push(`${rgb(c)} rg ${n2(x)} ${n2(y)} ${n2(w)} ${n2(h)} re f`) }
  line(x1: number, y1: number, x2: number, y2: number, c: RGB, w = 0.5, dash = '') { this.ops.push(`${rgb(c)} RG ${n2(w)} w [${dash}] 0 d ${n2(x1)} ${n2(y1)} m ${n2(x2)} ${n2(y2)} l S [] 0 d`) }
  path(pts: [number, number][], c: RGB, w: number, dash = '') { this.ops.push(`${rgb(c)} RG ${n2(w)} w [${dash}] 0 d ${pts.map((p, i) => `${n2(p[0])} ${n2(p[1])} ${i ? 'l' : 'm'}`).join(' ')} S [] 0 d`) }
  text(s: string, x: number, y: number, font: Font = 'R', size = 9.5, color: RGB = INK, align: 'l' | 'r' | 'c' = 'l') {
    const w = align === 'l' ? 0 : textWidth(s, font, size)
    this.ops.push(`BT /${FONT_ID[font]} ${size} Tf ${rgb(color)} rg ${n2(x - (align === 'r' ? w : align === 'c' ? w / 2 : 0))} ${n2(y)} Td ${lit(s)} Tj ET`)
  }

  para(s: string, o: { font?: Font; size?: number; color?: RGB; indent?: number; after?: number; bullet?: boolean } = {}) {
    const size = o.size ?? 9.5, lead = size * 1.4, indent = o.indent ?? (o.bullet ? 11 : 0)
    wrap(s, o.font ?? 'R', size, CW - indent).forEach((ln, i) => {
      this.need(lead); this.y -= lead
      if (o.bullet && i === 0) this.text('•', LM + 1, this.y + 3, 'R', size, o.color ?? INK)
      this.text(ln, LM + indent, this.y + 3, o.font ?? 'R', size, o.color ?? INK)
    })
    this.y -= o.after ?? 4
  }
  note(s: string) { this.para(s, { size: 8, color: MUTED }) }
  bullets(items: string[]) { for (const s of items) this.para(s, { bullet: true, after: 2 }) }

  h1(s: string, newPage = true) {
    if (newPage) this.newPage()
    this.y -= 20; this.text(s, LM, this.y + 3, 'B', 16, NAVY); this.y -= 10
    this.toc.push({ level: 0, text: s, page: this.pages.length })
  }
  h2(s: string, keep = 90) {
    this.need(keep)
    this.y -= 20; this.text(s, LM, this.y + 4, 'B', 11.5, NAVY); this.y -= 3
    this.toc.push({ level: 1, text: s, page: this.pages.length })
  }
  h3(s: string, keep = 40) { this.need(keep); this.y -= 14; this.text(s, LM, this.y + 3, 'B', 9.5, TEAL); this.y -= 2 }

  box(paras: string[], fill: RGB = TINT, bar: RGB = NAVY) {
    const lines = paras.flatMap((p) => wrap(p, 'R', 9, CW - 24))
    const h = lines.length * 12.5 + 14
    this.need(h + 4)
    this.rect(LM, this.y - h, CW, h, fill); this.rect(LM, this.y - h, 3, h, bar)
    lines.forEach((ln, i) => this.text(ln, LM + 13, this.y - 16 - i * 12.5, 'R', 9))
    this.y -= h + 6
  }

  /** Repeats its header on every page; a row is never split between pages. `widths` are relative. */
  table(head: string[], widths: number[], rows: Rich[][], right: number[] = []) {
    const total = widths.reduce((a, b) => a + b, 0)
    const w = widths.map((x) => (x / total) * CW), x = w.map((_, i) => LM + w.slice(0, i).reduce((a, b) => a + b, 0))
    const SIZE = 8, LEAD = 10, PAD = 4
    const place = (s: string, i: number, y: number, font: Font, color: RGB) => {
      const r = right.includes(i)
      this.text(s, r ? x[i] + w[i] - PAD : x[i] + PAD, y, font, font === 'M' ? 7.6 : SIZE, color, r ? 'r' : 'l')
    }
    const heads = head.map((h, i) => wrap(h, 'B', SIZE, w[i] - 2 * PAD))
    const hh = Math.max(...heads.map((h) => h.length)) * LEAD + 6
    const header = () => {
      this.rect(LM, this.y - hh, CW, hh, NAVY)
      heads.forEach((ls, i) => ls.forEach((s, k) => place(s, i, this.y - 11 - k * LEAD, 'B', WHITE)))
      this.y -= hh
    }
    const cells = rows.map((r) => r.map((c, i) => c.flatMap((ln) => wrap(ln.text, ln.font, ln.font === 'M' ? 7.6 : SIZE, w[i] - 2 * PAD).map((text) => ({ ...ln, text })))))
    const height = (r: Line[][]) => Math.max(1, ...r.map((c) => c.length)) * LEAD + 5
    this.need(hh + (cells.length ? height(cells[0]) : 0))
    header()
    cells.forEach((r, k) => {
      const h = height(r)
      if (this.y - h < BOTTOM) { this.newPage(); header() }
      if (k % 2) this.rect(LM, this.y - h, CW, h, ZEBRA)
      r.forEach((c, i) => c.forEach((ln, j) => place(ln.text, i, this.y - 10.5 - j * LEAD, ln.font, ln.color ?? INK)))
      this.line(LM, this.y - h, LM + CW, this.y - h, RULE, 0.4)
      this.y -= h
    })
    this.y -= 6
  }

  bars(items: [string, number][], color: RGB, shareOf?: number) {
    const rh = 13.5, lw = 120, vw = 96, max = Math.max(...items.map((i) => i[1]))
    this.need(items.length * rh + 8)
    const top = this.y
    for (const [label, v] of items) {
      this.y -= rh
      let size = 7.6
      while (size > 5.5 && textWidth(label, 'M', size) > lw - 8) size -= 0.4
      this.text(label, LM + lw - 6, this.y + 4, 'M', size, INK, 'r')
      const bw = Math.max(1.2, ((CW - lw - vw) * v) / max)
      this.rect(LM + lw, this.y + 2, bw, rh - 4.5, color)
      this.text(fmtInt(v) + (shareOf ? `  (${fmtPct(v, shareOf)})` : ''), LM + lw + bw + 4, this.y + 4, 'R', 7.8)
    }
    this.line(LM + lw, top, LM + lw, this.y, RULE, 0.8)
    this.y -= 10
  }

  /** Cumulative share of events against rank (log scale). Line styles differ as well as colours, for greyscale print. */
  cumulative(series: [string, number[], RGB, string][]) {
    const H = 200
    this.need(H + 8)
    const x0 = LM + 30, x1 = LM + CW - 10, y1 = this.y - 24, y0 = this.y - H + 26
    const maxRank = Math.max(10, ...series.map((s) => s[1].length)), lm = Math.log10(maxRank)
    const X = (r: number) => x0 + ((x1 - x0) * Math.log10(r)) / lm, Y = (p: number) => y0 + (y1 - y0) * p
    for (let p = 0; p <= 4; p++) { this.line(x0, Y(p / 4), x1, Y(p / 4), RULE); this.text(`${p * 25}%`, x0 - 4, Y(p / 4) - 2.5, 'R', 7.5, MUTED, 'r') }
    for (let r = 1; r <= maxRank; r *= 10) this.text(r.toLocaleString('en-US'), X(r), y0 - 12, 'R', 7.5, MUTED, 'c')
    this.text('Number of top-ranked items included (log scale)', (x0 + x1) / 2, y0 - 24, 'R', 7.8, MUTED, 'c')
    let lx = x0
    for (const [name, v, color, dash] of series) {
      const idx = [...new Set([...Array.from({ length: 301 }, (_, i) => Math.min(v.length, Math.max(1, Math.round(10 ** ((lm * i) / 300))))), v.length])].sort((a, b) => a - b)
      this.path(idx.map((r) => [X(r), Y(v[r - 1])]), color, 1.8, dash)
      this.line(lx, this.y - 9, lx + 22, this.y - 9, color, 1.8, dash)
      this.text(name, lx + 27, this.y - 12, 'R', 8)
      lx += 45 + textWidth(name, 'R', 8)
    }
    this.y -= H
  }

  serialize(title: string): Buffer {
    const out: Buffer[] = []
    const offsets: number[] = []
    let size = 0
    const push = (b: Buffer | string) => { const buf = typeof b === 'string' ? Buffer.from(b, 'latin1') : b; out.push(buf); size += buf.length }
    const obj = (id: number, ...body: (Buffer | string)[]) => { offsets[id] = size; push(`${id} 0 obj\n`); body.forEach(push); push('\nendobj\n') }
    push('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n')
    const kids: number[] = []
    this.pages.forEach((ops, i) => {
      const cid = 7 + i * 2, pid = cid + 1
      const stream = deflateSync(Buffer.from(ops.join('\n'), 'latin1'))
      obj(cid, `<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`, stream, '\nendstream')
      obj(pid, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PW} ${PH}] /Contents ${cid} 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> >>`)
      kids.push(pid)
    })
    obj(1, '<< /Type /Catalog /Pages 2 0 R >>')
    obj(2, `<< /Type /Pages /Count ${kids.length} /Kids [${kids.map((k) => `${k} 0 R`).join(' ')}] >>`)
    ;['Helvetica', 'Helvetica-Bold', 'Courier'].forEach((f, i) => obj(3 + i, `<< /Type /Font /Subtype /Type1 /BaseFont /${f} /Encoding /WinAnsiEncoding >>`))
    obj(6, `<< /Title ${lit(title)} /Producer ${lit('NDR console')} >>`)
    const last = 6 + this.pages.length * 2, xref = size
    push(`xref\n0 ${last + 1}\n0000000000 65535 f \n`)
    for (let id = 1; id <= last; id++) push(`${String(offsets[id]).padStart(10, '0')} 00000 n \n`)
    push(`trailer\n<< /Size ${last + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n${xref}\n%%EOF\n`)
    return Buffer.concat(out)
  }
}

const t = (text: string, color?: RGB): Rich => [{ text, font: 'R', color }]
const m = (text: string): Rich => [{ text, font: 'M' }]

const TITLE = 'NDR Source-to-Destination IP Analysis'

/** `inventory`: exact-address server inventory lookup (see flowInventory.ts). Omitted = the inventory was not consulted, which the report states. */
export function renderReport(a: Analysis, dns: DnsReport, meta: ReportMeta, inventory?: (ip: string) => PanelInventory, alerts?: Map<string, number>): Buffer {
  const doc = new Layout()
  const E = a.totals.events
  const top = <T>(l: T[], n: number) => l.slice(0, n)

  /** Short hostname cell used inside tables; the full result is in the DNS section. */
  const invLine = (ip: string): Rich => {
    const v = inventory?.(ip)
    if (!v || v.status === 'none') return []
    return v.status === 'matched' ? [{ text: `Inventory: ${v.name}`, font: 'B', color: NAVY }] : [{ text: 'Inventory: ambiguous, review', font: 'B', color: AMBER }]
  }
  const host = (ip: string): Rich => [...invLine(ip), ...dnsName(ip)]
  const dnsName = (ip: string): Rich => {
    if (!dns.enabled) return t('DNS lookup unavailable', MUTED)
    const r = dns.results.get(ip)
    if (!r) return t('Not looked up', MUTED)
    if (r.status === 'none') return t('No DNS name found', MUTED)
    if (r.status !== 'found') return t(r.status === 'failed' ? 'Lookup failed' : 'Lookup not completed', MUTED)
    const lines = t(r.names[0] + (r.forward === 'yes' ? '' : ' *'))
    if (r.names.length > 1) lines.push({ text: `+${r.names.length - 1} more (DNS section)`, font: 'R', color: MUTED })
    return lines
  }
  const cell = (c: Cell): Rich => (typeof c === 'string' ? t(c) : 'ip' in c ? m(c.ip) : host(c.dns))
  const spec = (s: TableSpec) => { doc.table(s.head, s.widths, s.rows.map((r) => r.map(cell)), s.right); if (s.note) doc.note(s.note) }
  const hostNote = () => doc.note('"Inventory:" = server inventory name, an exact address match in the imported server inventory (destinations without that line have no server inventory match). Other text = PTR (reverse DNS) result at report time. * = not confirmed by a forward lookup. A hostname does not establish that traffic is safe or malicious.')
  const times = (x: { first: number; last: number }) => `${fmtShort(x.first)}\n${fmtShort(x.last)}`

  // ---------- cover (page 1) and contents (page 2, filled in last)
  doc.rect(0, PH - 92 * MM, PW, 92 * MM, NAVY); doc.rect(0, PH - 95 * MM, PW, 3 * MM, TEAL)
  doc.text('NDR Source-to-Destination', LM, PH - 48 * MM, 'B', 27, WHITE)
  doc.text('IP Analysis', LM, PH - 61 * MM, 'B', 27, WHITE)
  doc.text('Generated by the NDR console for security analysts and managers', LM, PH - 76 * MM, 'R', 11, WHITE)
  doc.y = PH - 104 * MM
  doc.table(['Item', 'Value'], [40, 136], [
    [t('Reporting window'), t(`${fmtUtc(meta.from)} to ${fmtUtc(meta.to)} UTC`)],
    [t('Report generated'), t(`${fmtUtc(meta.generated)} UTC`)],
    [t('Filters'), t(meta.scopeLines.join(' '))],
    [t('Data source'), t(`ClickHouse table ${meta.table}, grouped by source IP and destination IP`)],
  ])
  doc.h3('About the dataset and its limitations')
  doc.para(`${fmtInt(a.totals.sources)} source IPs, ${fmtInt(a.totals.destinations)} destination IPs, ${fmtInt(a.totals.pairs)} source-destination pairs and ${fmtInt(E)} events${meta.filtered ? ' in the filtered selection. All shares are relative to that selection, not to all traffic' : ''}. No sampling.`)
  doc.bullets(['This report uses only source IP, destination IP, event count and first/last time. Ports, protocols, actions, bytes and verdicts are not analysed here.',
    'No event-level timeline or earlier baseline is used, so periodicity and novelty are not assessed.',
    'NAT, proxies and logging position can affect which address appears.',
    'This report alone cannot confirm a security incident, and it does not identify one.'])
  doc.newPage()

  // ---------- 1 executive summary
  doc.h1('1. Executive summary')
  const kpi: [string, number][] = [['Source IPs', a.totals.sources], ['Source-destination pairs', a.totals.pairs], ['Events', E], ['Destination IPs', a.totals.destinations]]
  doc.need(58)
  kpi.forEach(([label, v], i) => {
    const x = LM + (CW / 4) * i
    doc.rect(x, doc.y - 48, CW / 4 - 4, 48, TINT); doc.rect(x, doc.y - 2, CW / 4 - 4, 2.5, TEAL)
    doc.text(fmtInt(v), x + 8, doc.y - 24, 'B', 15, NAVY); doc.text(label, x + 8, doc.y - 39, 'R', 7.8, MUTED)
  })
  doc.gap(56)
  doc.h3('Key observations (observed facts)')
  const s0 = a.sources[0], d0 = a.destinations[0], f0 = a.sourcesByPeers[0], w0 = a.destinationsByPeers[0]
  const share10 = (v: number[]) => fmtPct(v[Math.min(10, v.length) - 1] * E, E)
  doc.bullets([
    `The most active source, ${s0.ip}, has ${fmtInt(s0.events)} events (${fmtPct(s0.events, E)}).`,
    `The top 10 sources hold ${share10(a.cumulative.sources)} of events; the top 10 destinations hold ${share10(a.cumulative.destinations)}.`,
    `The destination with the most events is ${d0.ip}: ${fmtInt(d0.events)} events (${fmtPct(d0.events, E)}) from ${fmtInt(d0.peers)} source(s).`,
    `The median source has ${a.medianDestinations.toLocaleString('en-US')} destination(s); ${fmtInt(a.singleDestinationSources)} sources (${fmtPct(a.singleDestinationSources, a.totals.sources)}) have exactly one. The widest is ${f0.ip} with ${fmtInt(f0.peers)}.`,
    `The destination reached by the most sources is ${w0.ip} (${fmtInt(w0.peers)} sources).`,
  ])
  doc.box(['Interpretation: concentration, repetition and high fan-out are reasons to check what a host does. They are not evidence of malicious or benign activity. No confirmed incident is supported by this data.'])
  doc.h3('Review queue', 70)
  if (a.observations.length) {
    doc.table(['ID', 'Observation for review', 'Scale'], [12, 100, 64], a.observations.map((o, i) => [t(`O${i + 1}`), t(o.title), t(o.scale)]))
    doc.note('Listed in the fixed order of the report rules. The order is not a severity rating.')
  } else doc.para('No observation rule was triggered for this selection. That is not a finding that the traffic is safe.')

  // ---------- 2 at a glance
  const ranking = (title: string, list: Agg[], kind: 'src' | 'dst', by: 'events' | 'peers', first: boolean) => {
    if (!first) doc.newPage()
    doc.h2(title)
    const rows = top(list, 15)
    doc.bars(rows.map((r) => [r.ip, by === 'events' ? r.events : r.peers]), kind === 'src' ? NAVY : TEAL, by === 'events' ? E : undefined)
    if (kind === 'src') doc.table(['#', 'Source IP', 'Destinations', 'Events', 'Share of events', 'First seen (UTC)', 'Last seen (UTC)'], [8, 38, 22, 24, 20, 32, 32],
      rows.map((r, i) => [t(String(i + 1)), m(r.ip), t(fmtInt(r.peers)), t(fmtInt(r.events)), t(fmtPct(r.events, E)), t(fmtShort(r.first)), t(fmtShort(r.last))]), [2, 3, 4])
    else {
      doc.table(['#', 'Destination IP', 'Inventory / DNS name', 'Sources', 'Events', 'Share of events'], [8, 36, 72, 20, 23, 17],
        rows.map((r, i) => [t(String(i + 1)), m(r.ip), host(r.ip), t(fmtInt(r.peers)), t(fmtInt(r.events)), t(fmtPct(r.events, E))]), [3, 4, 5])
      hostNote()
    }
  }
  doc.h1('2. At-a-glance metrics')
  doc.para('Each ranking shows the top 15; ties are ordered by events, then address. The appendices hold more detail.')
  ranking('2.1 Most active sources by event count', a.sources, 'src', 'events', true)
  ranking('2.2 Sources contacting the most unique destinations', a.sourcesByPeers, 'src', 'peers', false)
  ranking('2.3 Destinations with the most events', a.destinations, 'dst', 'events', false)
  ranking('2.4 Destinations reached by the most sources', a.destinationsByPeers, 'dst', 'peers', false)

  // ---------- 3 distribution
  doc.h1('3. Event distribution and concentration')
  doc.para('Share of all events covered as top-ranked items are added. A line that rises early shows strong concentration.')
  doc.cumulative([['Source IPs', a.cumulative.sources, NAVY, ''], ['Destination IPs', a.cumulative.destinations, TEAL, '6 2'], ['Source-destination pairs', a.cumulative.pairs, AMBER, '2 2']])
  const at = (v: number[], k: number) => fmtPct(v[Math.min(k, v.length) - 1] * E, E)
  doc.table(['Cutoff', 'Source IPs', 'Destination IPs', 'Pairs'], [44, 44, 44, 44], [1, 5, 10, 20, 50, 100, 1000].map((k) => [t(`Top ${fmtInt(k)}`), t(at(a.cumulative.sources, k)), t(at(a.cumulative.destinations, k)), t(at(a.cumulative.pairs, k))]), [1, 2, 3])
  const bk = (title: string, group: string, unit: string, list: Analysis['pairBuckets'], n: number) => {
    doc.h3(title, 135)
    doc.table([group, unit, `Share of ${unit.toLowerCase()}`, 'Events', 'Share of events'], [48, 32, 32, 34, 30],
      list.map((b) => [t(b.label), t(fmtInt(b.count)), t(fmtPct(b.count, n)), t(fmtInt(b.events)), t(fmtPct(b.events, E))]), [1, 2, 3, 4])
  }
  bk('Pairs grouped by events per pair', 'Events per pair', 'Pairs', a.pairBuckets, a.totals.pairs)
  bk('Sources grouped by events per source', 'Events per source', 'Sources', a.sourceEventBuckets, a.totals.sources)
  bk('Sources grouped by unique destinations', 'Destinations per source', 'Sources', a.sourceDestBuckets, a.totals.sources)
  doc.h3('Traffic by address type', 120)
  doc.table(['Source to destination', 'Sources', 'Destinations', 'Pairs', 'Events', 'Share of events'], [46, 24, 26, 24, 32, 24],
    a.matrix.map((x) => [t(`${x.from} to ${x.to.toLowerCase()}`), t(fmtInt(x.sources)), t(fmtInt(x.destinations)), t(fmtInt(x.pairs)), t(fmtInt(x.events)), t(fmtPct(x.events, E))]), [1, 2, 3, 4, 5])
  doc.note('Private = RFC 1918 or IPv6 unique local. Special = other non-global ranges. Address type does not establish ownership, location or who opened a connection.')

  // ---------- 4 observations
  doc.h1('4. Prioritized observations for review')
  doc.box(['"Observed" statements come from the data. "Why review" and "Possible explanations and caveats" are interpretation. Count confidence describes how reliably the figures reflect the query result. None of these observations is a confirmed incident.'])
  if (!a.observations.length) doc.para('No observation rule was triggered for this selection. See Methodology for the rules and thresholds.')
  a.observations.forEach((o, i) => {
    if (i) doc.newPage()
    doc.h2(`O${i + 1}. ${o.title}`, 170)
    doc.h3('Observed'); doc.para(o.observed)
    doc.para(`Time range of supporting rows: ${fmtUtc(o.span.first)} to ${fmtUtc(o.span.last)} UTC.`)
    o.tables.forEach(spec)
    if (o.tables.some((x) => x.rows.some((r) => r.some((c) => typeof c === 'object' && 'dns' in c)))) hostNote()
    doc.h3('Why an analyst may want to review it'); doc.para(o.why)
    doc.h3('Possible explanations and caveats'); doc.para(o.caveats)
    doc.h3('Suggested checks'); doc.bullets(o.checks)
    doc.box(['Count confidence: High (exact counts from the query result).', 'Security conclusion: Not determinable from this data. Not a confirmed incident.', ...o.trace.map((x) => `Trace: ${x}`)], TEALTINT, TEAL)
  })

  // ---------- 5 DNS
  doc.h1('5. Destination enrichment: server inventory and DNS')
  doc.h2('5.1 Server inventory mapping', 80)
  if (!inventory) doc.para('Server inventory names are not included in this report: the inventory was not consulted, or the person who requested it does not have inventory (Assets) access. Absence of a name here is not a "no match" result.')
  else {
    const ips = reportDestinations(a), evOf = new Map(a.destinations.map((d) => [d.ip, d.events]))
    const inv = ips.map((ip) => ({ ip, v: inventory(ip) }))
    const n = (st: PanelInventory['status']) => fmtInt(inv.filter((x) => x.v.status === st).length)
    doc.para(`Server inventory names come only from the imported server inventory and only by exact address match. They are separate from DNS names. Of ${fmtInt(ips.length)} destinations printed in this report: ${n('matched')} matched, ${n('none')} with no server inventory match, ${n('ambiguous')} ambiguous. "No server inventory match" means the address is not in the inventory; it does not show that no server exists. An address that could belong to several servers is marked Ambiguous and no name is chosen.`)
    doc.table(alerts ? ['Destination IP', 'Server inventory name', 'Mapping status', 'Open alerts', 'Events'] : ['Destination IP', 'Server inventory name', 'Mapping status', 'Events'], alerts ? [32, 60, 40, 20, 24] : [34, 72, 46, 24],
      inv.map(({ ip, v }) => [m(ip), v.status === 'matched' ? [{ text: v.name ?? '', font: 'B' as const }] : v.status === 'ambiguous' ? t(`Review: ${v.candidates.join(' / ') || 'several servers'}`, AMBER) : t('No server inventory match', MUTED), t(MAPPING_WORDS[v.status]), ...(alerts ? [t(fmtInt(alerts.get(ip) ?? 0))] : []), t(fmtInt(evOf.get(ip) ?? 0))]), alerts ? [3, 4] : [3])
    doc.note(alerts ? 'Open alerts = open, unsuppressed alerts whose asset is this address (same definition as the Assets page, counted when the report was generated). An alert is a lead for review, not confirmation of compromise. Denied-event counts are in the panel and CSV, not in this report.' : 'Open-alert counts are not included: they need inventory (Assets) access.')
  }
  doc.h2('5.2 DNS (PTR) lookups', 80)
  doc.box(['Reverse DNS can be missing, stale or incomplete, and is controlled by whoever administers the IP address block. A hostname, or the lack of one, does not establish that traffic is safe or malicious, and does not show which name the source requested.'])
  if (!dns.enabled) doc.para('DNS enrichment is unavailable: lookups are disabled on this server (NDR_REPORT_DNS=off). To enable it, allow the API server to query a DNS resolver and remove that setting.')
  else {
    const all: DnsResult[] = a.destinations.map((d) => dns.results.get(d.ip)).filter((x): x is DnsResult => !!x)
    const count = (st: DnsResult['status']) => fmtInt(all.filter((r) => r.status === st).length)
    doc.para(`Looked up ${fmtInt(all.length)} of ${fmtInt(a.totals.destinations)} destination IPs (those printed in this report plus the top 100 by events): ${count('found')} with a name, ${count('none')} with none, ${count('failed')} failed, ${count('not_completed')} not completed within the time budget. Other destinations were not looked up, which differs from having no name. Lookups ran after the reporting window and show DNS as it was then.`)
    doc.note('Fwd = Yes when a returned name resolves back to the same IP (up to 10 names checked). No is common for provider-generated names, and also occurs where internal DNS answers differently from public DNS (split-horizon). It is not a sign of abuse by itself. A DNS reply may list only some of the names for an address.')
    const hostFull = (r: DnsResult) => {
      if (r.status === 'found') return r.names.slice(0, 20).join('\n') + (r.names.length > 20 ? `\n+${r.names.length - 20} more names not shown` : '')
      return r.status === 'none' ? 'No DNS name found.' : r.status === 'failed' ? 'Lookup failed.' : 'Lookup not completed.'
    }
    doc.table(['Destination IP', 'DNS name (PTR)', 'Record', 'Fwd', 'Lookup date (UTC)', 'Source', 'Events'], [31, 62, 13, 10, 18, 27, 17],
      all.map((r) => [m(r.ip), t(hostFull(r)), t('PTR'), t({ yes: 'Yes', no: 'No', unverified: 'Unverified', '': '-' }[r.forward]), t(fmtUtc(r.at).slice(0, 10)), t(r.source), t(fmtInt(a.destinations.find((d) => d.ip === r.ip)!.events))]), [6])
  }

  // ---------- 6 methodology
  doc.h1('6. Methodology')
  doc.h2('6.1 Metric definitions')
  doc.table(['Metric', 'Definition and calculation'], [50, 126], [
    ['Event', 'One row of the traffic log table. Not necessarily one connection or request, and not a measure of bytes.'],
    ['Source-destination pair', 'A distinct (source IP, destination IP) combination, counted exactly.'],
    ['Events per address', 'Sum of the event counts of its pairs.'],
    ['Destinations per source; sources per destination', 'Number of pairs the address appears in, in that position.'],
    ['Share', 'Metric divided by the selection total. Rounded to one decimal.'],
    ['First seen / last seen', 'Earliest and latest event time among the aggregated rows.'],
  ].map((r) => r.map((x) => t(x))))
  doc.h2('6.2 Time, filtering and processing', 110)
  doc.bullets(['All times are UTC. The window includes its start second and excludes its end second.',
    ...meta.scopeLines, 'Rows with an empty source or destination IP are excluded.',
    'One grouped query supplies every figure. Nothing is sampled. A selection above the pair limit is refused, never truncated. The pair count here is exact, whereas the Source -> Destination IPs page and its PDF listing show an approximate figure.',
    'Logs that arrive late can change results if the same window is queried again. Completeness of log collection is not checked.'])
  doc.h2('6.3 Observation rules', 140)
  doc.bullets([
    `Few-source destinations: among the top ${RULES.narrowTopDestinations} destinations, those with at most ${RULES.narrowMaxSources} sources and at least ${RULES.narrowMinShare * 100}% of events each, ${RULES.narrowMinCombinedShare * 100}% combined.`,
    `Internal fan-out: private sources with at least ${RULES.fanPrivateMin} destinations and at least ${RULES.fanPrivateTimesMedian} times the private median.`,
    `Public fan-out: public sources with at least ${RULES.fanPublicMin} destinations.`,
    'Metadata addresses: any pair to a listed cloud metadata address.',
    `Public resolvers: private sources to listed resolver addresses, at least ${RULES.resolverMinShare * 100}% of events combined.`,
    `Heavy pairs: pairs with at least ${RULES.heavyPairShare * 100}% of events (up to 12).`,
    `Wide destinations: at least ${RULES.wideDstMinSources} sources and ${RULES.wideDstSourceShare * 100}% of all sources (up to 10).`,
    'These thresholds select items for review. Something below a threshold is not thereby safe.'])
  doc.h2('6.4 Server inventory mapping method', 80)
  doc.bullets(['A destination IP is looked up in the imported server inventory (Inventory page; the same source as Server (inventory) on the Assets page) by exact address. Nothing is inferred from nearby addresses, naming patterns or neighbouring rows.',
    'Matched: the inventory names exactly one server for the address. Ambiguous: several servers could own it (for example a shared address), so no name is chosen. No server inventory match: not in the inventory, or no inventory has been imported.',
    'Inventory names and DNS names are kept in separate columns and are never substituted for each other.'])
  doc.h2('6.5 DNS method', 80)
  doc.bullets(dns.enabled
    ? ['Reverse (PTR) lookup, then A or AAAA lookups for the forward check. The resolver used for each address is in the Source column.',
      'Public addresses use the configured public resolvers if the operator set any, otherwise the server\'s own. Other addresses are never sent to the configured public list: they use the configured internal resolvers first, if set, then the server\'s own. Authority for internal names is not verified.',
      'No WHOIS, geolocation, reputation or threat-intelligence lookup was performed.']
    : ['No DNS lookups were performed.'])

  // ---------- appendices
  doc.h1('Appendix A. Top 50 sources by event count')
  doc.table(['#', 'Source IP', 'Destinations', 'Events', 'Share', 'First seen (UTC)', 'Last seen (UTC)'], [8, 38, 22, 24, 16, 34, 34],
    top(a.sources, 50).map((r, i) => [t(String(i + 1)), m(r.ip), t(fmtInt(r.peers)), t(fmtInt(r.events)), t(fmtPct(r.events, E)), t(fmtShort(r.first)), t(fmtShort(r.last))]), [2, 3, 4])
  doc.h1(`Appendix B. Top ${TOP_PAIRS} source-destination pairs`)
  doc.table(['Source IP', 'Destination IP', 'Inventory / DNS name', 'Events', 'First / last (UTC)'], [31, 31, 64, 22, 28],
    a.topPairs.map((r) => [m(r.src), m(r.dst), host(r.dst), t(fmtInt(r.events)), t(times(r))]), [3])
  hostNote()

  // ---------- contents, running header and footer
  doc.use(1)
  doc.y = TOP
  doc.text('Contents', LM, doc.y - 17, 'B', 16, NAVY); doc.gap(34)
  const entries = doc.toc
  const step = Math.min(17, (doc.y - BOTTOM) / entries.length)
  for (const e of entries) {
    doc.gap(step)
    const font: Font = e.level ? 'R' : 'B', size = e.level ? 8.8 : 9.8, x = LM + (e.level ? 14 : 0)
    doc.text(e.text, x, doc.y, font, size, e.level ? INK : NAVY)
    doc.line(x + textWidth(e.text, font, size) + 6, doc.y + 1, LM + CW - 20, doc.y + 1, RULE, 0.6, '1 3')
    doc.text(String(e.page), LM + CW, doc.y, font, size, INK, 'r')
  }
  doc.pages.forEach((_, i) => {
    doc.use(i)
    if (i) {
      doc.rect(0, PH - 4, PW, 4, NAVY)
      doc.text(TITLE, LM, PH - 12 * MM, 'R', 7.6, MUTED)
      doc.text(`Window: ${fmtUtc(meta.from)} to ${fmtUtc(meta.to)} UTC`, PW - LM, PH - 12 * MM, 'R', 7.6, MUTED, 'r')
    }
    doc.line(LM, 13 * MM, PW - LM, 13 * MM, RULE)
    doc.text('Contains internal network data. Share on a need-to-know basis.', LM, 8.5 * MM, 'R', 7.6, MUTED)
    doc.text(`Page ${i + 1} of ${doc.pages.length}`, PW - LM, 8.5 * MM, 'R', 7.6, MUTED, 'r')
  })
  return doc.serialize(TITLE)
}
