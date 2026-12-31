// Minimal dependency-free PDF writer for the Source -> Destination IPs report.
// Landscape A4, built-in Helvetica / Courier fonts (no embedding), one deflated content stream per page.
// Streaming: a page is compressed and queued the moment it is full (drain() hands the bytes out), so memory stays flat for any report size.
// The page tree and cross-reference table are written last, which the PDF format allows.
import { deflateSync } from 'node:zlib'

const W = 842, H = 595, M = 40
const ROW = 12, FS = 8.5, CW = 0.6 * FS // Courier advance is exactly 0.6 em, so right-aligned numbers need no font metrics

/** WinAnsi-safe PDF string literal. Anything outside Latin-1 becomes "?". */
const lit = (s: string) => '(' + s.replace(/[^\x20-\x7e]/g, '?').replace(/([\\()])/g, '\\$1') + ')'
const fmt = (n: number) => String(Math.round(n * 100) / 100)

export interface PdfPair { dst: string; events: number; first: string; last: string }
export interface PdfGroup { src: string; pairs: PdfPair[] }
export interface PdfMeta { title: string; lines: string[]; sources: number; pairs: number; events: number }

export class FlowPdf {
  private cur: string[] = []
  private out: Buffer[] = []
  private size = 0
  private pageCount = 0
  private offsets: number[] = []
  private kids: number[] = []
  private y = 0
  private first = true
  private meta: PdfMeta
  constructor(meta: PdfMeta) { this.meta = meta; this.push('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n'); this.newPage() }

  private text(font: 'F1' | 'F2' | 'F3' | 'F4', size: number, x: number, y: number, s: string, gray = 0) {
    this.cur.push(`BT /${font} ${size} Tf ${gray} g ${fmt(x)} ${fmt(y)} Td ${lit(s)} Tj ET`)
  }
  private rightText(font: 'F3' | 'F4', x: number, y: number, s: string) { this.text(font, FS, x - s.length * CW, y, s) }
  private rect(x: number, y: number, w: number, h: number, gray: number) { this.cur.push(`${gray} g ${fmt(x)} ${fmt(y)} ${fmt(w)} ${fmt(h)} re f 0 g`) }

  private columnHeader() {
    this.rect(M, this.y - 3, W - 2 * M, ROW + 2, 0.9)
    this.text('F2', FS, M + 6, this.y, 'Destination IP')
    this.text('F2', FS, 450 - 29, this.y, 'Events')
    this.text('F2', FS, 480, this.y, 'First Seen (UTC)')
    this.text('F2', FS, 640, this.y, 'Last Seen (UTC)')
    this.y -= ROW + 4
  }

  private push(b: Buffer | string) { const buf = typeof b === 'string' ? Buffer.from(b, 'latin1') : b; this.out.push(buf); this.size += buf.length }
  private obj(id: number, body: Buffer | string) { this.offsets[id] = this.size; this.push(`${id} 0 obj\n`); this.push(body); this.push('\nendobj\n') }
  /** Compress the finished page and queue it. Object ids: 1-7 are fixed (written last); page n uses 8 + 2n (content) and 9 + 2n (page). */
  private flushPage() {
    if (!this.cur.length) return
    const n = this.pageCount++
    const footer = [
      `0.75 G 0.5 w ${M} 28 m ${W - M} 28 l S`,
      `BT /F1 7.5 Tf 0.4 g ${M} 17 Td ${lit('NDR - Source to Destination IPs')} Tj ET`,
      `BT /F1 7.5 Tf 0.4 g ${W - M - 40} 17 Td ${lit(`Page ${n + 1}`)} Tj ET`,
    ]
    const stream = deflateSync(Buffer.from([...this.cur, ...footer].join('\n'), 'latin1'))
    const cid = 8 + n * 2, pid = cid + 1
    this.obj(cid, Buffer.concat([Buffer.from(`<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'), stream, Buffer.from('\nendstream', 'latin1')]))
    this.obj(pid, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Contents ${cid} 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> >>`)
    this.kids.push(pid)
    this.cur = []
  }

  private newPage() {
    this.flushPage()
    this.y = H - M
    if (this.first) {
      this.first = false
      this.text('F2', 16, M, this.y - 10, this.meta.title)
      this.y -= 30
      for (const l of this.meta.lines) { this.text('F1', 8.5, M, this.y, l, 0.25); this.y -= 11 }
      this.text('F2', 9, M, this.y - 2, `${this.meta.sources.toLocaleString('en-US')} source IPs   |   about ${this.meta.pairs.toLocaleString('en-US')} source-destination pairs   |   ${this.meta.events.toLocaleString('en-US')} events`)
      this.y -= 22
    } else {
      this.text('F2', 9, M, this.y - 4, this.meta.title, 0.35)
      this.y -= 22
    }
    this.columnHeader()
  }

  private need(h: number) { if (this.y - h < M + 14) this.newPage() }

  /** One source IP and every destination it talked to. The band keeps at least two rows with it, so a heading is never stranded at a page bottom. */
  addGroup(g: PdfGroup) {
    const events = g.pairs.reduce((a, p) => a + p.events, 0)
    this.need(ROW * 3 + 6)
    this.rect(M, this.y - 3, W - 2 * M, ROW + 1, 0.96)
    this.text('F4', FS + 0.5, M + 2, this.y, `Source IP: ${g.src}`)
    const sum = `${g.pairs.length.toLocaleString('en-US')} destination IP${g.pairs.length === 1 ? '' : 's'}, ${events.toLocaleString('en-US')} events`
    this.text('F1', FS, W - M - 2 - sum.length * 0.5 * FS, this.y, sum, 0.3)
    this.y -= ROW + 2
    for (const p of g.pairs) {
      if (this.y - ROW < M + 14) {
        this.newPage()
        this.text('F4', FS, M + 2, this.y, `Source IP: ${g.src} (continued)`, 0.35)
        this.y -= ROW
      }
      this.text('F3', FS, M + 14, this.y, p.dst)
      this.rightText('F3', 450, this.y, p.events.toLocaleString('en-US'))
      this.text('F3', FS, 480, this.y, p.first)
      this.text('F3', FS, 640, this.y, p.last)
      this.y -= ROW
    }
    this.y -= 4
  }

  /** Bytes ready to send (whole pages finished so far). Call after addGroup(); the returned chunks are removed from the queue. */
  drain(): Buffer[] { const o = this.out; this.out = []; return o }

  /** Flush the last page and write the page tree, fonts, info, cross-reference table and trailer. Returns the remaining bytes. */
  finish(): Buffer[] {
    this.flushPage()
    this.obj(1, '<< /Type /Catalog /Pages 2 0 R >>')
    this.obj(2, `<< /Type /Pages /Count ${this.kids.length} /Kids [${this.kids.map((k) => `${k} 0 R`).join(' ')}] >>`)
    this.obj(3, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    this.obj(4, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
    this.obj(5, '<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>')
    this.obj(6, '<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>')
    this.obj(7, `<< /Title ${lit(this.meta.title)} /Producer ${lit('NDR console')} >>`)
    const last = 7 + this.pageCount * 2
    const xref = this.size
    this.push(`xref\n0 ${last + 1}\n0000000000 65535 f \n`)
    for (let id = 1; id <= last; id++) this.push(`${String(this.offsets[id]).padStart(10, '0')} 00000 n \n`)
    this.push(`trailer\n<< /Size ${last + 1} /Root 1 0 R /Info 7 0 R >>\nstartxref\n${xref}\n%%EOF\n`)
    return this.drain()
  }
}
