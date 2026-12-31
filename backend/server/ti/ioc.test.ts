import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cidrContainsIp, defang, detectType, expandAddressList, iocCoversIp, normaliseEntry, parseCidr, parseCidrIndicator, parseDomain, parseIp, parseSha256 } from './ioc.ts'

test('defanging restores dots, schemes and brackets without changing anything else', () => {
  assert.equal(defang('31[.]59[.]44[.]29'), '31.59.44.29')
  assert.equal(defang('cloudflare[.]avicforging[.]com'), 'cloudflare.avicforging.com')
  assert.equal(defang('hxxps://evil[.]example[.]com/a'), 'https://evil.example.com/a')
  assert.equal(defang('example(dot)com'), 'example.com')
  assert.equal(defang('  "1[.]2[.]3[.]4",'), '1.2.3.4')
  assert.equal(defang('1.2.3.4​'), '1.2.3.4')            // hidden characters are removed
})

test('IP validation: valid, malformed and non-public addresses', () => {
  const ok = parseIp('13[.]229[.]236[.]43'); assert.ok(ok.ok && ok.normalized === '13.229.236.43')
  for (const bad of ['256.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', '1.2.3.04', 'abc', '', '1.2.3.4/24', '999.999.999.999']) assert.equal(parseIp(bad).ok, false, bad)
  for (const priv of ['10.1.2.3', '192.168.0.9', '172.16.5.5', '127.0.0.1', '169.254.1.1', '224.0.0.1', '0.0.0.0', '100.64.1.1', '::1', 'fe80::1']) {
    const r = parseIp(priv); assert.equal(r.ok, false, priv); if (!r.ok) assert.equal(r.reject.code, 'not_public')
  }
  const v6 = parseIp('2606:4700:4700::1111'); assert.ok(v6.ok && v6.normalized === '2606:4700:4700::1111')
})

test('shorthand lists expand to explicit addresses only inside one /24', () => {
  assert.deepEqual(expandAddressList('193[.]37[.]32[.]72, .90, .103, .105').addresses, ['193.37.32.72', '193.37.32.90', '193.37.32.103', '193.37.32.105'])
  const r = expandAddressList('45[.]92[.]229[.]1–11'); assert.equal(r.addresses.length, 11); assert.equal(r.addresses[0], '45.92.229.1'); assert.equal(r.addresses[10], '45.92.229.11')
  const two = expandAddressList('173[.]239[.]211[.]147–175, 234–251'); assert.equal(two.addresses.length, 29 + 18); assert.ok(two.addresses.includes('173.239.211.234') && two.addresses.includes('173.239.211.251'))
  assert.deepEqual(expandAddressList('111[.]68[.]4[.]13 -.14').addresses, ['111.68.4.13', '111.68.4.14'])
  assert.deepEqual(expandAddressList('63[.]141[.]229[.]226-.230').addresses, ['63.141.229.226', '63.141.229.227', '63.141.229.228', '63.141.229.229', '63.141.229.230'])
  assert.equal(expandAddressList('216[.]73[.]161[.]70–90, 112–123, 129–137').addresses.length, 21 + 12 + 9)
})

test('a reversed / typo range is rejected on its own and nothing is guessed; the rest of the line still imports', () => {
  const r = expandAddressList('45[.]119[.]54[.]124-.126, .128-.129, .131-.36, .138-.142')
  assert.equal(r.rejected.length, 1); assert.equal(r.rejected[0].code, 'ambiguous_range'); assert.match(r.rejected[0].token, /131-\.?36|131-36/)
  assert.ok(!r.addresses.some((a) => a.endsWith('.136')) && !r.addresses.some((a) => a.endsWith('.131')))
  assert.ok(r.addresses.includes('45.119.54.124') && r.addresses.includes('45.119.54.142'))
  assert.equal(r.addresses.length, 3 + 2 + 5)
})

test('out-of-range octets, leading zeros and orphan shorthand are rejected', () => {
  assert.equal(expandAddressList('1.2.3.250-260').addresses.length, 0)
  assert.equal(expandAddressList('1.2.3.4, .300').rejected.length, 1)
  assert.equal(expandAddressList('.5, .6').addresses.length, 0)           // no full address to anchor the prefix
  assert.equal(expandAddressList('1.2.3.4, .007').addresses.length, 1)
})

test('entries: private addresses inside a list are rejected individually', () => {
  const r = normaliseEntry({ raw: '10.0.0.5, .6', type_hint: 'ip', source_id: 's' })
  assert.equal(r.items.length, 0); assert.equal(r.rejects.length, 2); assert.ok(r.rejects.every((x) => x.code === 'not_public'))
})

test('IPv6 entries are not treated as shorthand lists', () => {
  const r = normaliseEntry({ raw: '2606:4700:4700::1111', source_id: 's' }); assert.equal(r.items.length, 1); assert.equal(r.items[0].type, 'ip'); assert.equal(r.rejects.length, 0)
})

test('CIDR: canonicalised, host bits flagged, broad ranges refused, /32 collapses to an address', () => {
  const ok = parseCidrIndicator('45.119.54.77/24'); assert.ok(ok.ok); if (ok.ok) assert.equal(ok.normalized, '45.119.54.0/24')
  const real = parseCidrIndicator('45.119.54.0/26'); assert.ok(real.ok && real.normalized === '45.119.54.0/26' && real.warnings.length === 0)
  for (const broad of ['45.0.0.0/8', '13.0.0.0/16', '104.16.0.0/13', '0.0.0.0/0', '45.119.0.0/23']) { const r = parseCidrIndicator(broad); assert.equal(r.ok, false, broad); if (!r.ok) assert.equal(r.reject.code, 'range_too_broad') }
  const one = parseCidrIndicator('45.115.124.42/32'); assert.ok(one.ok && one.type === 'ip' && one.normalized === '45.115.124.42')
  assert.equal(parseCidrIndicator('1.2.3.4/33').ok, false); assert.equal(parseCidrIndicator('bad/24').ok, false)
  assert.equal(parseCidrIndicator('10.0.0.0/24').ok, false)               // private
  assert.equal(parseCidrIndicator('2001:db8::/32').ok, false)             // too broad and documentation
  const c = parseCidr('45.119.54.0/24'); assert.ok(c.ok && cidrContainsIp(c.cidr, '45.119.54.200') && !cidrContainsIp(c.cidr, '45.119.55.1'))
  assert.ok(iocCoversIp('cidr', '45.119.54.0/24', '45.119.54.9')); assert.ok(iocCoversIp('ip', '1.2.3.4', '1.2.3.4')); assert.ok(!iocCoversIp('domain', 'a.com', '1.2.3.4'))
})

test('domains: valid, internationalised, and every malformed form refused', () => {
  const ok = parseDomain('v[.]teruishuo[.]net'); assert.ok(ok.ok && ok.normalized === 'v.teruishuo.net')
  assert.ok(parseDomain('WEB-H3W9QJ[.]sat-servir[.]top').ok)
  assert.ok(parseDomain('hxxps://stream-o34nme[.]sat-boleto[.]top/path').ok)
  for (const bad of ['localhost', 'a..b.com', '-a.com', 'a-.com', 'a.c', 'a.123', '1.2.3.4', '*.example.com', 'exa mple.com', '', 'a_b.com', `${'a'.repeat(64)}.com`]) assert.equal(parseDomain(bad).ok, false, bad)
})

test('SHA-256 only: other lengths and non-hex are refused', () => {
  const h = 'f81d7f4746b3c259fe7253eae6ec948ef42fbae420d731de7cc52d8d2b516bb3'
  assert.ok(parseSha256(h).ok); assert.ok(parseSha256(h.toUpperCase()).ok); assert.ok(parseSha256('sha256:' + h).ok)
  for (const bad of [h.slice(1), h + 'a', h.replace('f', 'g'), 'd41d8cd98f00b204e9800998ecf8427e', 'da39a3ee5e6b4b0d3255bfef95601890afd80709', '0'.repeat(64)]) assert.equal(parseSha256(bad).ok, false, bad)
})

test('type detection never mistakes a file name for a domain', () => {
  assert.equal(detectType('q.jsp'), 'file_name'); assert.equal(detectType('login.jsp'), 'file_name'); assert.equal(detectType('port.py'), 'file_name'); assert.equal(detectType('upg.war'), 'file_name')
  assert.equal(detectType('aptupdate[.]org'), 'domain'); assert.equal(detectType('1[.]2[.]3[.]4'), 'ip'); assert.equal(detectType('45.119.54.0/24'), 'cidr'); assert.equal(detectType('x'.repeat(5)), null)
})

test('unknown types and over-long entries are rejected, reference types keep their text', () => {
  assert.equal(normaliseEntry({ raw: 'x', type_hint: 'banana', source_id: 's' }).rejects[0].code, 'unknown_type')
  assert.equal(normaliseEntry({ raw: 'a'.repeat(2500), type_hint: 'ip', source_id: 's' }).rejects[0].code, 'too_long')
  const j = normaliseEntry({ raw: 'F4FEBC55EA12B31AE17CFB7E614AFDA8', type_hint: 'ja3s', source_id: 's' }); assert.equal(j.items[0].normalized, 'f4febc55ea12b31ae17cfb7e614afda8')
  assert.equal(normaliseEntry({ raw: 'nothex', type_hint: 'ja3s', source_id: 's' }).items.length, 0)
  const p = normaliseEntry({ raw: 'X-Implant-Token', type_hint: 'http_header', source_id: 's' }); assert.equal(p.items[0].normalized, 'X-Implant-Token')
})
