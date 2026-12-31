import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { classifyIp, normalizeIp, parseCsv, parseImport, type InvAsset } from './model.ts'
import { buildIndex, resolveTarget } from './resolve.ts'

// Synthetic servers: documentation-style names, RFC 5737 / RFC 1918 addresses. Nothing here is real inventory.
const CSV = `name,hostname,environment,role,criticality,public_ip,private_ip,services,owner
web-prod-01,web-prod-01.example.test,production,web frontend,critical,100.128.0.10,10.20.0.11,"443/tcp:https;80/tcp",platform
db-prod-01,db-prod-01.example.test,prod,database,critical,,10.20.1.21,5432/tcp:postgres,data
web-dev-01,web-dev-01.example.test,development,web frontend,low,100.128.0.20,10.30.0.11,443/tcp,platform
`
const assets = (csv = CSV, existing: InvAsset[] = []) => parseImport('csv', csv, existing)

describe('inventory parsing and validation', () => {
  it('parses a CSV with quoted fields, aliases and multiple IPs', () => {
    const p = assets()
    assert.deepEqual(p.errors, [])
    assert.equal(p.assets.length, 3)
    const web = p.assets[0]
    assert.equal(web.environment, 'production')
    assert.deepEqual(web.ips.map((i) => [i.ip, i.scope, i.kind]), [['100.128.0.10', 'public', 'host'], ['10.20.0.11', 'private', 'host']])
    assert.deepEqual(web.services.map((s) => `${s.port}/${s.protocol}:${s.name}`), ['443/tcp:https', '80/tcp:'])
    assert.equal(p.assets[1].environment, 'production', '"prod" is an alias of production')
  })

  it('rejects malformed addresses, wrong scopes and unusable addresses, row by row', () => {
    const p = assets(`name,environment,criticality,public_ip,private_ip
a,production,high,999.1.1.1,10.0.0.1
b,production,high,10.0.0.9,
c,production,high,,100.128.0.5
d,production,high,127.0.0.1,
e,production,high,,010.0.0.1
f,production,high,not-an-ip,
g,production,high,,10.0.0.7`)
    const by = (n: number) => p.errors.filter((e) => e.row === n).map((e) => e.message).join(' | ')
    assert.match(by(2), /not a valid IP/)
    assert.match(by(3), /private address but is listed under public_ip/)
    assert.match(by(4), /public address but is listed under private_ip/)
    assert.match(by(5), /loopback address/)
    assert.match(by(6), /not a valid IP/, 'leading zeros are ambiguous (octal) and refused')
    assert.match(by(7), /not a valid IP/)
    assert.deepEqual(p.assets.map((a) => a.name), ['g'], 'only the clean row survives')
  })

  it('rejects an unknown environment or criticality, a missing name, a duplicate name and a duplicate hostname', () => {
    const p = assets(`name,hostname,environment,criticality,private_ip
x1,h1.example.test,production,critical,10.0.0.1
X1,h2.example.test,production,critical,10.0.0.2
x3,h1.example.test,production,critical,10.0.0.3
,h4.example.test,production,critical,10.0.0.4
x5,h5.example.test,moon,critical,10.0.0.5
x6,h6.example.test,production,severe,10.0.0.6`)
    const msgs = p.errors.map((e) => e.message).join('\n')
    assert.match(msgs, /duplicate name "X1"/)
    assert.match(msgs, /duplicate hostname "h1.example.test"/)
    assert.match(msgs, /name is required/)
    assert.match(msgs, /"moon" is not an environment/)
    assert.match(msgs, /"severe" is not a criticality/)
    assert.deepEqual(p.assets.map((a) => a.name), ['x1'])
  })

  it('refuses one host address on two servers, inside the file and against stored servers', () => {
    const inFile = assets(`name,environment,criticality,private_ip
a,production,high,10.0.0.1
b,production,high,10.0.0.1`)
    assert.match(inFile.errors.map((e) => e.message).join(), /10\.0\.0\.1 is already assigned to "a"/)
    const stored = assets(`name,environment,criticality,private_ip\nold,production,high,10.0.0.5`).assets
    const clash = assets(`name,environment,criticality,private_ip\nnew,production,high,10.0.0.5`, stored)
    assert.match(clash.errors.map((e) => e.message).join(), /"old" \(existing\)/)
  })

  it('allows a shared address only when every server lists it as shared, and warns about it', () => {
    const ok = assets(`name,environment,criticality,private_ip,shared_ip,services
a,production,high,10.0.0.1,100.128.0.50,443/tcp
b,production,high,10.0.0.2,100.128.0.50,8443/tcp`)
    assert.deepEqual(ok.errors, [])
    assert.ok(ok.warnings.some((w) => /100\.128\.0\.50 is shared with/.test(w.message)))
    const mixed = assets(`name,environment,criticality,private_ip,public_ip,shared_ip
a,production,high,10.0.0.1,100.128.0.50,
b,production,high,10.0.0.2,,100.128.0.50`)
    assert.ok(mixed.errors.length >= 1, 'a host address cannot also be shared')
  })

  it('refuses a bad service string and an oversized file, and survives broken CSV', () => {
    assert.match(assets(`name,environment,criticality,private_ip,services\na,production,high,10.0.0.1,99999/tcp`).errors[0].message, /is not a service/)
    assert.match(parseImport('csv', 'x'.repeat(1_000_000)).errors[0].message, /larger than/)
    assert.match(parseImport('csv', 'name,environment\n"unterminated').errors[0].message, /unterminated/)
    assert.match(parseImport('csv', 'foo,bar\n1,2').errors[0].message, /"name" column is required/)
    assert.match(parseImport('json', '{nope').errors[0].message, /not valid JSON/)
    assert.deepEqual(parseCsv('a,"b,c"\n"d""e",f\n'), [['a', 'b,c'], ['d"e', 'f']])
  })

  it('accepts the JSON form and strips markup and control characters from text', () => {
    const p = parseImport('json', JSON.stringify({ assets: [{ name: 'api-prod-01', environment: 'production', criticality: 'high', role: 'API <script>alert(1)</script>\u0007', private_ips: ['10.20.2.5'], public_ips: ['100.128.0.77'], services: [{ port: 8443, protocol: 'tcp', name: 'api' }], kubernetes: { namespace: 'payments', service: 'api' } }] }))
    assert.deepEqual(p.errors, [])
    assert.ok(!/[<>\u0007]/.test(p.assets[0].role))
    assert.deepEqual(p.assets[0].k8s, { namespace: 'payments', service: 'api' })
  })

  it('normalises IPv6 and classifies scope', () => {
    assert.equal(normalizeIp('2001:DB8:0:0:0:0:0:1'), '2001:db8::1')
    assert.equal(normalizeIp('1.2.3'), null)
    assert.deepEqual(classifyIp('10.1.2.3'), { scope: 'private' })
    assert.deepEqual(classifyIp('203.0.113.9'), { error: '203.0.113.9 is a reserved address and cannot identify a server' }, 'documentation ranges are reserved: use real ranges in production')
  })
})

// the resolver tests use real-looking public addresses (RFC 5737 ranges are "reserved" for the validator, so the index is built directly)
const A = (name: string, env: InvAsset['environment'], crit: InvAsset['criticality'], ips: [string, 'public' | 'private', 'host' | 'shared'][], services: InvAsset['services'] = []): InvAsset =>
  ({ name, hostname: `${name}.example.test`, environment: env, role: 'role', criticality: crit, owner: '', ips: ips.map(([ip, scope, kind]) => ({ ip, scope, kind })), services, k8s: null, notes: '' })
const WEB = A('web-prod-01', 'production', 'critical', [['198.18.0.10', 'public', 'host'], ['10.20.0.11', 'private', 'host']])
const DB = A('db-prod-01', 'production', 'critical', [['10.20.1.21', 'private', 'host']])
const DEV = A('web-dev-01', 'development', 'low', [['198.18.0.20', 'public', 'host'], ['10.30.0.11', 'private', 'host']])
const IX = buildIndex([WEB, DB, DEV])

describe('destination -> server resolution', () => {
  it('names the private server behind a public address when the firewall translated it (high confidence)', () => {
    const r = resolveTarget(IX, { published_ip: '198.18.0.10', internal_ip: '10.20.0.11', port: 443 })
    assert.equal(r.status, 'resolved')
    if (r.status !== 'resolved') return
    assert.equal(r.target.name, 'web-prod-01')
    assert.deepEqual(r.matched_by, ['private_ip', 'public_ip'])
    assert.equal(r.confidence, 'high')
    assert.equal(r.target.environment, 'production')
    assert.deepEqual(r.target.public_ips, ['198.18.0.10']); assert.deepEqual(r.target.private_ips, ['10.20.0.11'])
  })

  it('does not trust a public address when the firewall translated it to an address the inventory disagrees with', () => {
    const r = resolveTarget(IX, { published_ip: '198.18.0.10', internal_ip: '10.20.1.21' })
    assert.equal(r.status, 'unknown')
    if (r.status === 'unknown') { assert.equal(r.code, 'conflict'); assert.match(r.reason, /inventory and the firewall disagree/); assert.deepEqual(r.candidates.sort(), ['db-prod-01', 'web-prod-01']) }
    const stale = resolveTarget(IX, { published_ip: '198.18.0.10', internal_ip: '10.99.9.9' })
    assert.equal(stale.status, 'unknown')
    if (stale.status === 'unknown') { assert.equal(stale.code, 'conflict'); assert.match(stale.reason, /not in the inventory/) }
  })

  it('maps east-west traffic by the private destination, and a translated address alone (published address unlisted) at medium confidence', () => {
    const ew = resolveTarget(IX, { published_ip: '10.20.1.21', port: 5432 })
    assert.equal(ew.status === 'resolved' && ew.target.name, 'db-prod-01')
    assert.equal(ew.status === 'resolved' && ew.confidence, 'high')
    const nat = resolveTarget(IX, { published_ip: '198.18.0.99', internal_ip: '10.30.0.11' })
    assert.equal(nat.status === 'resolved' && nat.target.name, 'web-dev-01')
    assert.equal(nat.status === 'resolved' && nat.confidence, 'medium')
    assert.match(nat.status === 'resolved' ? nat.notes.join() : '', /198\.18\.0\.99 is not listed for web-dev-01/)
  })

  it('reports Unknown with a reason when the destination is not in the inventory', () => {
    const r = resolveTarget(IX, { published_ip: '198.18.5.5', internal_ip: '10.77.7.7', port: 22 })
    assert.equal(r.status, 'unknown')
    if (r.status === 'unknown') { assert.equal(r.code, 'not_in_inventory'); assert.match(r.reason, /Neither 198\.18\.5\.5 nor the translated address 10\.77\.7\.7 is in the inventory/) }
    assert.equal(resolveTarget(buildIndex([]), { published_ip: '198.18.0.10' }).status === 'unknown' && (resolveTarget(buildIndex([]), { published_ip: '198.18.0.10' }) as any).code, 'no_inventory')
    assert.equal((resolveTarget(IX, {}) as any).code, 'no_address')
  })

  it('a public address with a private mapping but no translated address is medium confidence and says so', () => {
    const r = resolveTarget(IX, { published_ip: '198.18.0.20', port: 443 })
    assert.equal(r.status, 'resolved')
    if (r.status === 'resolved') { assert.equal(r.confidence, 'medium'); assert.match(r.notes.join(), /not confirmed by the firewall log/) }
  })

  it('shared addresses (load balancer / reverse proxy): resolved only when the internal address or the port singles out one server', () => {
    const a = A('app-a', 'production', 'high', [['10.50.0.1', 'private', 'host'], ['198.18.1.1', 'public', 'shared']], [{ port: 443, protocol: 'tcp', name: '' }])
    const b = A('app-b', 'production', 'high', [['10.50.0.2', 'private', 'host'], ['198.18.1.1', 'public', 'shared']], [{ port: 8443, protocol: 'tcp', name: '' }])
    const ix = buildIndex([a, b])
    const byNat = resolveTarget(ix, { published_ip: '198.18.1.1', internal_ip: '10.50.0.2' })
    assert.equal(byNat.status === 'resolved' && byNat.target.name, 'app-b')
    const byPort = resolveTarget(ix, { published_ip: '198.18.1.1', port: 8443, protocol: 'tcp' })
    assert.equal(byPort.status === 'resolved' && byPort.target.name, 'app-b')
    assert.deepEqual(byPort.status === 'resolved' && byPort.matched_by, ['shared_ip', 'service_port'])
    const neither = resolveTarget(ix, { published_ip: '198.18.1.1', port: 22 })
    assert.equal(neither.status, 'unknown')
    if (neither.status === 'unknown') { assert.equal(neither.code, 'ambiguous'); assert.deepEqual(neither.candidates.sort(), ['app-a', 'app-b']) }
    assert.equal((resolveTarget(ix, { published_ip: '198.18.1.1' }) as any).code, 'ambiguous', 'no port and no translated address: never pick one')
  })

  it('a server with several IPs resolves from any of them', () => {
    const multi = A('multi', 'staging', 'medium', [['10.60.0.1', 'private', 'host'], ['10.60.0.2', 'private', 'host'], ['198.18.2.2', 'public', 'host']])
    const ix = buildIndex([multi])
    for (const ip of ['10.60.0.1', '10.60.0.2', '198.18.2.2']) assert.equal((resolveTarget(ix, { published_ip: ip }) as any).target.name, 'multi')
  })
})

describe('NAT table layout (tab-separated, Sl no / NM-Public IP / NM-Private IP / Host Name)', () => {
  const TABLE = 'Sl no\tNM-Public IP\tNM-Private IP\tHost Name\n1\t202.87.54.15\tFree-IP\tFree-IP\n2\t202.87.54.11\t192.168.5.239\tamc-dev-app\n3\t202.87.34.33\t192.168.5.75\tstocknote-pub\n4\t202.87.54.12\t192.168.5.124\tstocknote-pub\n'
  it('imports it as is: placeholder row ignored, repeated name merged, environment defaults to other', () => {
    const p = parseImport('csv', TABLE)
    assert.deepEqual(p.errors, [])
    assert.deepEqual(p.assets.map((a) => a.name), ['amc-dev-app', 'stocknote-pub'])
    assert.deepEqual(p.assets[1].ips.map((i) => i.ip), ['202.87.34.33', '202.87.54.12', '192.168.5.75', '192.168.5.124'])
    assert.equal(p.assets[0].environment, 'other')
    assert.match(p.warnings.map((w) => w.message).join('\n'), /placeholder/)
  })
})
