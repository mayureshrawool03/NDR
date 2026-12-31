// Reputation and NDR context for one address, inside IP Intelligence. Two different things are shown side by side and labelled as different things:
//   * AbuseIPDB abuse confidence: community-reported context about the address (provider data, with its age)
//   * NDR risk: what THIS platform observed and scored (incidents in the NDR)
// Every state of the lookup is shown as itself: Not checked, Lookup failed, Lookup paused, Not applicable, Stale. None of them is ever drawn as "clean".
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Panel, Empty } from '@/ui'
import { post, type Reply, type ApiError } from '@/lib/api'
import { useApi } from '@/lib/queries'
import { fmtFull, fmtInt, fmtTime, NA } from '@/lib/format'
import { ageText, scoreTone, STATUS_LABEL, statusTone, TIPS, ttlText, type IntelReply, type Reputation } from '@/lib/intel'

const U = 'Unknown'
const Field = ({ label, children, title }: { label: string; children: React.ReactNode; title?: string }) => <div title={title}><div className="dim" style={{ fontSize: 11 }}>{label.toUpperCase()}</div><div>{children}</div></div>

export function ReputationPanel({ ip }: { ip: string }) {
  const qc = useQueryClient()
  const key = ['v4', '/api/v4/intel/ip', { ip }]
  const q = useApi<IntelReply>('/api/v4/intel/ip', { ip }, { stale: 60_000 })
  const [forced, setForced] = useState<IntelReply | null>(null)
  const refresh = useMutation<Reply<IntelReply>, ApiError>({
    mutationFn: () => post<Reply<IntelReply>>('/api/v4/intel/ip', { ip, refresh: true }),
    onSuccess: (r) => { setForced(r.data); qc.setQueryData(key, r) },
  })
  const data = forced ?? q.data?.data
  const rep = data?.reputation
  const canRefresh = !!rep && rep.classification.lookup_eligible && rep.status !== 'disabled' && rep.status !== 'not_configured'
  return (
    <Panel title="Reputation and NDR risk" sub="Two separate measures: what AbuseIPDB reports about this address, and what this NDR observed. Neither alone proves anything about this traffic." q={q}
      actions={<button className="btn sm" disabled={!canRefresh || refresh.isPending} onClick={() => refresh.mutate()} title={canRefresh ? 'Ask AbuseIPDB again (rate-limited; declined if the stored result is very recent)' : 'A refresh is not possible for this address or while lookups are not enabled'}>
        <RefreshCw size={13} /> {refresh.isPending ? 'Refreshing' : 'Refresh'}</button>}>
      {q.isPending && !data ? <div className="dim">Loading reputation…</div>
        : q.isError && !data ? <div className="note warn" role="alert">Reputation could not be loaded ({q.error?.message ?? 'request failed'}). This says nothing about the address.</div>
        : data && rep ? (
          <div className="stack" style={{ gap: 12 }}>
            {refresh.isError && <div className="note warn" role="alert">Refresh failed: {refresh.error?.message}. The earlier result, if any, is still shown.</div>}
            <div className="grid g-2" style={{ gap: 14 }}>
              <AbuseCard rep={rep} />
              <NdrCard ndr={data.ndr} />
            </div>
            {rep.status === 'ok' || rep.status === 'stale' ? <Details rep={rep} /> : null}
            <div className="dim" style={{ fontSize: 11.5 }}>
              Source: AbuseIPDB (abuseipdb.com){rep.looked_up_at ? <> · last successful lookup {fmtFull(rep.looked_up_at)} ({ageText(rep.age_sec)})</> : ' · no successful lookup'}{rep.max_age_days ? ` · reports from the last ${rep.max_age_days} days` : ''} · cache lifetime {ttlText(rep.cache_ttl_sec)}
            </div>
          </div>) : null}
    </Panel>
  )
}

export function AbuseCard({ rep }: { rep: Reputation }) {
  const has = (rep.status === 'ok' || rep.status === 'stale') && rep.data
  const tone = statusTone(rep.status)
  return (
    <div className="panel" style={{ padding: 12 }} aria-label="AbuseIPDB reputation">
      <div className="row wrap" style={{ gap: 8 }}>
        <span className="dim" style={{ fontSize: 11 }} title={TIPS.abuse}>ABUSEIPDB ABUSE CONFIDENCE ⓘ</span><div className="grow" />
        <span className={`badge ${tone}`} data-testid="lookup-status">{STATUS_LABEL[rep.status]}</span>
      </div>
      {has ? (
        <>
          <div className="row" style={{ alignItems: 'baseline', gap: 6, marginTop: 6 }} title={TIPS.abuse}>
            <span className="num" style={{ fontSize: 30, fontWeight: 600 }} data-testid="abuse-score">{rep.data!.abuse_confidence_score}</span><span className="dim">/ 100</span>
            <span className={`badge ${scoreTone(rep.data!.abuse_confidence_score)}`}>{rep.data!.abuse_confidence_score >= 75 ? 'High' : rep.data!.abuse_confidence_score >= 25 ? 'Moderate' : 'Low'}</span>
          </div>
          <meter min={0} max={100} value={rep.data!.abuse_confidence_score} style={{ width: '100%' }} aria-label="Abuse confidence score" />
          {rep.status === 'stale' && <div className="note warn" role="status" data-testid="stale-note" style={{ marginTop: 8 }}>Stale: last checked {ageText(rep.age_sec)} (older than the {ttlText(rep.cache_ttl_sec)} cache lifetime). Reputation may have changed.</div>}
          <div className="dim" style={{ fontSize: 11.5, marginTop: 6 }}>Context about the address, not evidence about this traffic. A score of 0 does not mean safe.</div>
        </>
      ) : (
        <div style={{ marginTop: 8 }}>
          <div style={{ fontSize: 18, fontWeight: 600 }} data-testid="abuse-none">{rep.status === 'lookup_failed' ? 'Lookup failed' : rep.status === 'rate_limited' ? 'Lookup paused' : rep.status === 'not_applicable' ? 'Not applicable' : 'Not checked'}</div>
          <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>{rep.note || rep.classification.reason}</div>
          {rep.last_error && <div className="note warn" role="alert" style={{ marginTop: 8 }}>{rep.last_error.message}{rep.last_error.at ? ` (${fmtTime(rep.last_error.at)})` : ''}</div>}
        </div>
      )}
      {rep.status === 'stale' && rep.last_error && <div className="note warn" role="alert" style={{ marginTop: 8 }}>Refresh failed: {rep.last_error.message}</div>}
    </div>
  )
}

export function NdrCard({ ndr }: { ndr: IntelReply['ndr'] }) {
  return (
    <div className="panel" style={{ padding: 12 }} aria-label="NDR risk">
      <div className="dim" style={{ fontSize: 11 }} title={TIPS.ndr}>NDR RISK (THIS PLATFORM) ⓘ</div>
      {!ndr ? <div style={{ marginTop: 8 }}><div style={{ fontSize: 18, fontWeight: 600 }}>{U}</div><div className="dim" style={{ fontSize: 12 }}>Incident history could not be read.</div></div>
        : ndr.max_risk != null ? (
          <>
            <div className="row" style={{ alignItems: 'baseline', gap: 6, marginTop: 6 }} title={TIPS.ndr}><span className="num" style={{ fontSize: 30, fontWeight: 600 }} data-testid="ndr-risk">{Math.round(ndr.max_risk)}</span><span className="dim">/ 100 highest incident risk</span></div>
            <div className="dim" style={{ fontSize: 12 }}>{fmtInt(ndr.as_source)} incident{ndr.as_source === 1 ? '' : 's'} as source · {fmtInt(ndr.as_destination)} as destination · {fmtInt(ndr.open)} open</div>
          </>
        ) : (
          <div style={{ marginTop: 8 }}><div style={{ fontSize: 18, fontWeight: 600 }} data-testid="ndr-none">No NDR incident as source</div><div className="dim" style={{ fontSize: 12 }}>{ndr.as_destination ? `${ndr.as_destination} incident${ndr.as_destination === 1 ? '' : 's'} where it is the destination.` : 'This address is not in any NDR incident.'} No incident is not the same as safe.</div></div>
        )}
      <div className="dim" style={{ fontSize: 11.5, marginTop: 6 }}>Computed from observed network evidence. It is not a reputation.</div>
    </div>
  )
}

function Details({ rep }: { rep: Reputation }) {
  const d = rep.data!
  return (
    <div className="grid g-3" style={{ gap: 12 }} aria-label="AbuseIPDB details">
      <Field label="Total reports" title={TIPS.reports}>{fmtInt(d.total_reports)}{d.num_distinct_users != null ? <span className="dim"> from {fmtInt(d.num_distinct_users)} reporter{d.num_distinct_users === 1 ? '' : 's'}</span> : ''}</Field>
      <Field label="Last reported">{d.last_reported_at ? fmtFull(Date.parse(d.last_reported_at) / 1000) : (d.total_reports === 0 ? 'No reports in the window' : U)}</Field>
      <Field label="Country">{d.country_name ?? d.country_code ?? U}{d.country_name && d.country_code ? <span className="dim"> ({d.country_code})</span> : ''}</Field>
      <Field label="ISP">{d.isp ?? U}</Field>
      <Field label="Usage type">{d.usage_type ?? U}</Field>
      <Field label="Domain">{d.domain ?? U}</Field>
      <Field label="Hostnames">{d.hostnames.length ? d.hostnames.join(', ') : U}</Field>
      <Field label="ASN" title={TIPS.asn}>{NA}<span className="dim"> (not in AbuseIPDB's answer)</span></Field>
      <Field label="Tor exit node">{d.is_tor == null ? U : d.is_tor ? 'Yes' : 'No'}</Field>
      <Field label="On an AbuseIPDB whitelist">{d.is_whitelisted == null ? U : d.is_whitelisted ? 'Yes (AbuseIPDB advises not to act on this alone)' : 'No'}</Field>
      <Field label="Address">{rep.classification.scope === 'public' ? 'Public (globally routable)' : rep.classification.scope}</Field>
      <Field label="Freshness" title={TIPS.freshness}>{rep.fresh ? 'Current' : 'Stale'} · {ageText(rep.age_sec)}</Field>
    </div>
  )
}

export function NdrIncidents({ data }: { data: IntelReply | undefined }) {
  const ndr = data?.ndr
  return (
    <Panel title="Incidents and reputation history" sub="NDR incidents that involve this address, and how its AbuseIPDB reputation changed between lookups" flush>
      <div className="grid g-2" style={{ gap: 0 }}>
        <div style={{ padding: 12 }}>
          <div className="dim" style={{ fontSize: 11, marginBottom: 6 }}>NDR INCIDENTS</div>
          {!ndr || !ndr.incidents.length ? <Empty title="No NDR incident involves this address" hint="That is not the same as safe: it only means no detection fired." /> : (
            <table className="tbl dense"><thead><tr><th>Incident</th><th>Role</th><th>Severity</th><th>Status</th><th>NDR risk</th><th>Last seen</th></tr></thead>
              <tbody>{ndr.incidents.map((i) => <tr key={i.id}><td><Link to={`/ml/alerts/${encodeURIComponent(i.id)}`}>{i.category.replace(/_/g, ' ')}</Link></td><td>{i.role}</td><td><span className={`badge ${i.severity}`}>{i.severity}</span></td><td>{i.status.replace(/_/g, ' ')}</td><td className="num">{Math.round(i.risk)}</td><td className="num">{fmtTime(i.last_seen)}</td></tr>)}</tbody></table>)}
          {ndr?.truncated && <div className="dim" style={{ fontSize: 11.5 }}>Showing the 15 most recent.</div>}
        </div>
        <div style={{ padding: 12 }}>
          <div className="dim" style={{ fontSize: 11, marginBottom: 6 }}>ABUSEIPDB REPUTATION HISTORY</div>
          {!data?.history.length ? <Empty title="No stored lookups" hint="A snapshot is kept when the score or the number of reports changes." /> : (
            <table className="tbl dense"><thead><tr><th>Looked up</th><th>Score</th><th>Reports</th><th>Last reported</th></tr></thead>
              <tbody>{data.history.map((h) => <tr key={h.looked_up_at + ':' + h.score}><td className="num">{fmtFull(h.looked_up_at)}</td><td className="num">{h.score}</td><td className="num">{fmtInt(h.total_reports)}</td><td className="num">{h.last_reported_at ? fmtFull(Date.parse(h.last_reported_at) / 1000) : '—'}</td></tr>)}</tbody></table>)}
        </div>
      </div>
    </Panel>
  )
}
