import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseProviderFile } from './providers.ts'

test('the converter turns provider-published files into the range file the module reads (synthetic fixtures)', { skip: !existsSync(join(import.meta.dirname, '../../scripts/ti-provider-ranges.mjs')) && 'converter script is not part of this repository' }, () => {
  const d = mkdtempSync(join(tmpdir(), 'ti-prov-'))
  writeFileSync(join(d, 'aws.json'), JSON.stringify({ prefixes: [{ ip_prefix: '13.229.0.0/16', service: 'EC2' }, { ip_prefix: '13.229.0.0/16', service: 'AMAZON' }, { ip_prefix: 'junk' }], ipv6_prefixes: [{ ipv6_prefix: '2600:1f18::/36' }] }))
  writeFileSync(join(d, 'gcp.json'), JSON.stringify({ prefixes: [{ ipv4Prefix: '34.64.0.0/10' }, { ipv6Prefix: '2600:1900::/28' }] }))
  writeFileSync(join(d, 'azure.json'), JSON.stringify({ values: [{ properties: { addressPrefixes: ['20.235.0.0/16', '2603:1000::/24'] } }] }))
  writeFileSync(join(d, 'cf.txt'), '173.245.48.0/20\n103.21.244.0/22\n')
  const out = join(d, 'ranges.json')
  const log = execFileSync('node', [join(import.meta.dirname, '../../scripts/ti-provider-ranges.mjs'), '--aws', join(d, 'aws.json'), '--gcp', join(d, 'gcp.json'), '--azure', join(d, 'azure.json'), '--cloudflare', join(d, 'cf.txt'), '--out', out]).toString()
  assert.match(log, /AWS: 2 range/); assert.match(log, /Azure: 2 range/)
  const parsed = parseProviderFile(readFileSync(out, 'utf8'), 'test'); assert.equal(parsed.skipped, 0)
  const by = (p: string) => parsed.ranges.filter((r) => r.provider === p).map((r) => r.text)
  assert.deepEqual(by('AWS').sort(), ['13.229.0.0/16', '2600:1f18::/36']); assert.deepEqual(by('Cloudflare').sort(), ['103.21.244.0/22', '173.245.48.0/20']); assert.ok(parsed.ranges.filter((r) => r.provider === 'Cloudflare').every((r) => r.kind === 'cdn'))
  assert.throws(() => execFileSync('node', [join(import.meta.dirname, '../../scripts/ti-provider-ranges.mjs'), '--out', out], { stdio: 'pipe' }))
})
