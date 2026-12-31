// Plain-language analysis of firewall system and configuration records.
// Two sources: (1) a small built-in reference for event types and configuration areas we know (marked "reference"), and
// (2) wording derived only from the record's own fields (marked "derived"). Nothing here is checked against the live firewall configuration.

export interface Analysis {
  basis: 'reference' | 'derived'
  title: string
  what: string
  meaning: string
  causes: string[]
  checks: string[]
  extracted: [string, string][]
  limits: string[]
}

const SEVERITY: Record<string, string> = {
  critical: 'The firewall rates this as critical: a function has failed or is unavailable. Treat it as needing prompt attention.',
  high: 'The firewall rates this as high: a serious condition that can degrade or interrupt a function.',
  medium: 'The firewall rates this as medium: worth reviewing, but usually not an outage by itself.',
  low: 'The firewall rates this as low: minor, usually no action unless it repeats.',
  informational: 'The firewall rates this as informational: a routine notice. No action is normally needed.',
}

const COMPONENT: Record<string, string> = {
  vpn: 'the VPN service (IKE negotiation and IPsec tunnels)',
  sslmgr: 'the SSL manager service (certificates and SSL/TLS decryption settings)',
  auth: 'the authentication service (administrator and user logins)',
  globalprotect: 'GlobalProtect (remote-access VPN portal and gateway)',
  ha: 'high availability (the active/passive firewall pair)',
  dhcp: 'the DHCP service',
  general: 'the general system',
}

const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g

interface Known { title: string; what: string; meaning?: string; causes: string[]; checks: string[] }
const EVENTS: Record<string, Known> = {
  'ike-nego-p1-fail-common': {
    title: 'VPN tunnel setup failed at IKE phase 1',
    what: 'Two VPN gateways first agree on how to talk securely (IKE phase 1) before an IPsec tunnel can be built. This record says that first step failed, so the tunnel did not come up.',
    causes: [
      'The remote side identifies itself with an ID (here an IP address) that does not match any IKE gateway configured on this firewall for that peer.',
      'The IKE gateway has the wrong "peer identification" or "peer address", or the remote device sends a different ID than expected.',
      'Pre-shared key, IKE version or crypto proposal mismatch between the two sides.',
      'The remote peer is not one of your configured partners (for example an unknown host trying to connect to the VPN port).',
    ],
    checks: [
      'Find the IKE gateway used by the tunnel named in the Object field, and compare its peer identification and peer address with the ID in the message.',
      'Ask the remote side what ID and address they send, and confirm the pre-shared key and proposals match.',
      'If the address in the message is not a known partner, treat repeated attempts as unwanted connection attempts and check whether the VPN port should be reachable from there.',
      'If it repeats at a steady interval, the remote device is retrying automatically: the cause is a standing misconfiguration, not a one-off.',
    ],
  },
  'sslmgr-config-p2-success': {
    title: 'SSL manager finished loading its configuration',
    what: 'After a configuration commit, the SSL manager service reloads its settings in phases. This record says phase 2 completed successfully.',
    meaning: 'This is a normal, successful step. It usually appears shortly after a commit, so it is a useful marker that the configuration was applied.',
    causes: ['A configuration commit, or the service restarting.'],
    checks: ['No action needed. If you are looking for what changed, look at the configuration records near this time.'],
  },
}

function bySuffix(id: string): string {
  if (/-fail(ed|ure)?(-|$)/.test(id)) return 'The event name ends in "fail", so it describes something that did not work.'
  if (/-success(-|$)/.test(id)) return 'The event name ends in "success", so it describes something that completed normally.'
  if (/-(down|lost|disconnect)/.test(id)) return 'The event name suggests a connection or service going down.'
  if (/-(up|established|connected)(-|$)/.test(id)) return 'The event name suggests a connection or service coming up.'
  return ''
}

export function analyzeSystem(r: any): Analysis {
  const id = String(r.event_id ?? '')
  const k = EVENTS[id]
  const ips = [...new Set(String(r.description ?? '').match(IP_RE) ?? [])]
  const extracted: [string, string][] = []
  if (ips.length) extracted.push(['Addresses in the message', ips.join(', ')])
  if (r.object) extracted.push(['Object the firewall tied this to', r.object])
  const comp = COMPONENT[r.subtype] ?? (r.subtype ? `the "${r.subtype}" component` : 'the firewall')
  const sev = SEVERITY[r.severity] ?? 'The record has no recognised severity.'
  if (k) {
    return { basis: 'reference', title: k.title, what: k.what, meaning: `${k.meaning ? k.meaning + ' ' : ''}${sev}`, causes: k.causes, checks: k.checks, extracted,
      limits: ['The explanation is general guidance for this event type. It is not checked against your firewall\'s actual configuration.'] }
  }
  const hint = bySuffix(id)
  return {
    basis: 'derived',
    title: id ? `System event ${id}` : 'System event',
    what: `${comp[0].toUpperCase()}${comp.slice(1)} reported this event${r.module ? ` (module: ${r.module})` : ''}. The firewall's own message is: "${r.description ?? 'no message'}".${hint ? ' ' + hint : ''}`,
    meaning: sev,
    causes: [],
    checks: [`This event type is not in the built-in reference. Search the vendor's system-log event list for "${id || r.subtype}", and compare how often it occurs below with what you consider normal.`],
    extracted,
    limits: ['No built-in explanation exists for this event type, so the text above is built only from the fields in the record.'],
  }
}

// Meaning of known path nodes, matched against segments such as "log-settings" or "rulebase".
const AREAS: [RegExp, string][] = [
  [/\/log-settings\/profiles\//, 'a log forwarding profile. These profiles decide which logs (traffic, threat and so on) are sent to which destinations, such as a syslog server.'],
  [/\/rulebase\/security\/rules\//, 'a security policy rule.'],
  [/\/rulebase\/nat\/rules\//, 'a NAT policy rule.'],
  [/\/address-group\//, 'an address group.'],
  [/\/address\//, 'an address object.'],
  [/\/service-group\//, 'a service group.'],
  [/\/service\//, 'a service object.'],
  [/\/zone\//, 'a security zone.'],
  [/\/network\/interface\//, 'a network interface.'],
  [/\/network\/virtual-router\//, 'a virtual router (routing).'],
  [/\/network\/ike\/gateway\//, 'an IKE gateway (VPN peer definition).'],
  [/\/network\/tunnel\/ipsec\//, 'an IPsec tunnel.'],
  [/\/deviceconfig\/system/, 'device-level system settings (management, DNS, NTP and similar).'],
  [/\/certificate\//, 'a certificate.'],
]

export function analyzeConfig(r: any): Analysis {
  const path = String(r.config_path ?? '')
  const names = [...path.matchAll(/entry\[@name='([^']*)'\]/g)].map((m) => m[1])
  const vsys = (path.match(/\/vsys\/entry\[@name='([^']*)'\]/) ?? [])[1]
  const area = AREAS.find(([re]) => re.test(path))
  const obj = r.config_object || names[names.length - 1]
  const extracted: [string, string][] = []
  if (obj) extracted.push(['Object', obj])
  if (vsys) extracted.push(['Virtual system', vsys])
  if (r.record_name) extracted.push(['Record name (meaning unconfirmed)', r.record_name])
  const limits = [
    'This record contains the configuration path only. It does not say who made the change, what the change was (added, edited or deleted), or whether the commit succeeded, so none of that is stated here.',
    'The path shows where in the configuration tree this record points, not what the new value is.',
  ]
  return {
    basis: area ? 'reference' : 'derived',
    title: obj ? `Configuration record for ${obj}` : 'Configuration record',
    what: `The firewall logged a configuration record at "${path}". ${area ? `That location is ${area[1]}` : 'That location is not in the built-in reference, so only the path structure is described.'}${obj ? ` The object is named "${obj}".` : ''}${vsys ? ` It belongs to virtual system "${vsys}".` : ''}`,
    meaning: 'A configuration record means something at this location in the firewall configuration was touched. Treat it as an audit trail entry: confirm that it matches a change someone planned.',
    causes: [],
    checks: [
      'Compare the time with your change records to confirm someone planned this change.',
      'Check the system events around the same time below: a commit usually leaves a trail there, for example services reloading their configuration.',
      'To see exactly what changed and who changed it, use the firewall\'s own configuration audit or commit history.',
      ...(area && /log-settings/.test(path) ? ['Because this is a log forwarding profile, a wrong edit can stop logs reaching this platform. If traffic or threat logs go quiet after this time, check Log freshness on Firewall Analysis.'] : []),
    ],
    extracted,
    limits,
  }
}
