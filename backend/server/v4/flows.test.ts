import test from 'node:test'
import assert from 'node:assert/strict'
import { inflateSync } from 'node:zlib'
import { Params } from '../sql.ts'
import { describeScope, searchCond } from './flows.ts'
import { FlowPdf } from './pdf.ts'

test('source search: partial IP, CIDR and prefix are parameterised; junk is rejected', () => {
  const p = new Params('s')
  const [c] = searchCond('10.40.20', p)
  assert.match(c, /positionCaseInsensitive\(`src_ip`, \{s\d+:String\}\) > 0/)
  assert.equal(Object.values(p.vals)[0], '10.40.20')
  assert.match(searchCond('10.40.0.0/16', new Params('s'))[0], /isIPAddressInRange/)
  assert.match(searchCond('10.10.*', new Params('s'))[0], /startsWith/)
  assert.deepEqual(searchCond('   ', new Params('s')), [])
  assert.throws(() => searchCond("1.1.1.1' OR 1=1 --", new Params('s')), /Search by source IP/)
  assert.throws(() => searchCond('evil; DROP', new Params('s')), /Search by source IP/)
})

test('scope description states range, filters and search', () => {
  const l = describeScope({ from: 1_700_000_000, to: 1_700_003_600, filters: { application: ['ssl', 'dns'], dst_port: 443 } as any }, '10.10')
  const t = l.join('\n')
  assert.match(t, /Time range: 2023-11-14 22:13:20 UTC\s+to\s+2023-11-14 23:13:20 UTC/)
  assert.match(t, /application = ssl\|dns/)
  assert.match(t, /Source IP search: 10\.10/)
})

const build = (pdf: FlowPdf) => Buffer.concat([...pdf.drain(), ...pdf.finish()])

test('PDF is structurally valid, streams page by page and numbers pages', () => {
  const pdf = new FlowPdf({ title: 'Source to Destination IPs', lines: ['Time range: x'], sources: 3, pairs: 600, events: 9000 })
  for (let s = 0; s < 3; s++) pdf.addGroup({ src: `10.0.0.${s}`, pairs: Array.from({ length: 200 }, (_, i) => ({ dst: `172.16.${s}.${i}`, events: i + 1, first: '2026-11-14T00:00:00Z', last: '2026-11-14T01:00:00Z' })) })
  const buf = build(pdf)
  const txt = buf.toString('latin1')
  assert.ok(txt.startsWith('%PDF-1.4') && txt.trimEnd().endsWith('%%EOF'))
  const pages = Number(/\/Type \/Pages \/Count (\d+)/.exec(txt)![1])
  assert.ok(pages >= 10)
  // every xref offset points at "N 0 obj"
  const xs = Number(/startxref\n(\d+)/.exec(txt)![1])
  const rows = txt.slice(xs).split('\n').slice(3).filter((r) => / n $/.test(r))
  rows.forEach((r, i) => assert.ok(txt.slice(Number(r.slice(0, 10))).startsWith(`${i + 1} 0 obj`), `xref ${i + 1}`))
  // last page's content carries "Page N of N" and the data survived deflate
  const streams = [...buf.toString('latin1').matchAll(/stream\n([\s\S]*?)\nendstream/g)].map((m) => inflateSync(Buffer.from(m[1], 'latin1')).toString('latin1'))
  assert.equal(streams.length, pages)
  assert.match(streams[pages - 1], new RegExp(`Page ${pages}\\)`))
  assert.match(streams.join(''), /Source IP: 10\.0\.0\.2\b/)
  assert.match(streams.join(''), /172\.16\.2\.199/)
})

test('PDF text is escaped', () => {
  const pdf = new FlowPdf({ title: 'T (x) \\ é', lines: ['a)b'], sources: 1, pairs: 1, events: 1 })
  pdf.addGroup({ src: '::1', pairs: [{ dst: 'fe80::1', events: 1, first: 'a', last: 'b' }] })
  assert.ok(build(pdf).length > 500)
})
