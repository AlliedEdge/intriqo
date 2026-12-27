import { useState } from 'react'
import { Link } from 'react-router-dom'
import { eventsApi } from '@/api'
import { Badge, Button, Card, EmptyState, ErrorState, KeyValue, LoadingRows, PageHeader, Pagination, SectionHeading, TableFrame } from '@/components/ui'
import { usePolling } from '@/hooks/usePolling'
import { formatDate, relativeTime } from '@/lib/format'
import type { SecurityEvent } from '@/types/api'

type Receipt = {
  observation_id: string
  manifest_sha256: string
  candidate: string
  budget: string
  backend: string
  threshold: number
  feature_contract: string
  valid: boolean
  reason: string | null
  scores: { rf: number; xgb: number; l16: number } | null
  combined: number | null
  decision: boolean | null
  length: number | null
  cold_start: boolean | null
  inference_ms: number | null
  queue_ms: number
  batch_size: number
  ordinal: number
  context_epoch: number
}

function score(value?: number | null) {
  return typeof value === 'number' && Number.isFinite(value) ? value.toFixed(6) : '—'
}

function ms(value: number | null) {
  return typeof value === 'number' ? value.toFixed(1) + ' ms' : '—'
}

export function WorkerStatus() {
  const query = usePolling((signal) => eventsApi.mlStatus(signal), 'advisory-worker', { intervalMs: 10000 })
  const status = query.data
  const state = query.error ? 'API unavailable' : status?.state ?? (query.loading ? 'Checking' : 'Unknown')
  return <><Badge tone={state === 'READY' ? 'success' : 'neutral'}>{state}</Badge>
    {status?.last_seen && <small className="muted"> {status.actor} · {relativeTime(status.last_seen)} · {status.delivery_failures} failed deliveries · {status.drops} drops</small>}</>
}

function Verdict({ row }: { row: Receipt }) {
  if (!row.valid || row.decision == null) {
    return <><Badge tone="warning">Abstained</Badge> <span className="mono">{row.reason || 'unavailable'}</span></>
  }
  return <Badge tone={row.decision ? 'info' : 'neutral'}>{row.decision ? 'At or above threshold' : 'Below threshold'}</Badge>
}

export function ReceiptDetails({ event }: { event: SecurityEvent }) {
  const row = event.details as unknown as Receipt
  return <Card className="panel">
    <SectionHeading title="ML classification" description="Research only · Shadow mode · Advisory evidence excluded from incident and response workflows." />
    <div className="dashboard-meta"><Verdict row={row} /><span>Scores are uncalibrated.</span></div>
    <dl className="key-value-grid">
      <KeyValue label="RF" value={row.scores?.rf ?? "—"} />
      <KeyValue label="XGBoost" value={row.scores?.xgb ?? "—"} />
      <KeyValue label="LSTM L16" value={row.scores?.l16 ?? "—"} />
      <KeyValue label="Combined score" value={row.combined ?? "—"} />
      <KeyValue label="Frozen threshold (≥)" value={String(row.threshold)} />
      <KeyValue label="Phase 5C ensemble" value={row.candidate + ' · budget ' + row.budget} />
      <KeyValue label="Bundle SHA-256" value={row.manifest_sha256} mono />
      <KeyValue label="Feature contract" value={row.feature_contract} />
      <KeyValue label="Backend" value={row.backend} mono />
      <KeyValue label="History" value={row.length == null ? 'Unavailable' : row.length + '/16 · ' + (row.cold_start ? 'Cold start' : 'Full window')} />
      <KeyValue label="Inference" value={ms(row.inference_ms)} />
      <KeyValue label="Queue wait" value={ms(row.queue_ms)} />
      <KeyValue label="Batch size" value={String(row.batch_size)} />
      <KeyValue label="Observation" value={row.observation_id} mono />
      <KeyValue label="Receipt / context epoch" value={row.ordinal + ' / ' + row.context_epoch} />
      <KeyValue label="Received by API" value={formatDate(event.ingested_at, true)} />
    </dl>
  </Card>
}

export function ClassificationHistory() {
  const [page, setPage] = useState(1)
  const query = usePolling(signal => eventsApi.list({ event_type: 'ML_CLASSIFICATION', page, page_size: 20 }, signal), 'shadow-' + page, { intervalMs: 5000 })
  const data = query.data
  return <div className="page-stack">
    <Link className="inline-link" to="/events">← IDS events</Link>
    <PageHeader eyebrow="RESEARCH ONLY" title="ML classifications" description="Shadow observations from retired flows. Advisory decisions are separate from detector alerts and confirmed incidents." actions={<Button variant="secondary" size="sm" icon="refresh" onClick={query.refresh}>Refresh</Button>} />
    <Card className="panel">
      <SectionHeading title="Ensemble worker" action={<WorkerStatus />} description="Phase 5C · Candidate A · Frozen operating point · Uncalibrated scores" />
    </Card>
    <Card className="panel">
      <SectionHeading title="Observation history" description="Select a receipt for full precision, model fingerprint and sequence context." />
      {query.error ? <ErrorState message="Classification history unavailable" onRetry={query.refresh} /> :
        !data ? <LoadingRows columns={8} /> :
        data.items.length === 0 ? <EmptyState icon="network" title="No observations yet" description="No advisory receipts have reached this control plane." /> :
        <><TableFrame><table className="data-table"><thead><tr>{['Received','Advisory','RF','XGBoost','LSTM L16','Combined','Threshold','History','Inference','Queue'].map(label => <th key={label}>{label}</th>)}</tr></thead>
        <tbody>{data.items.map(event => {
          const row = event.details as unknown as Receipt
          return <tr key={event.event_id}>
            <td><Link className="table-link" to={'/events/' + event.event_id}>{formatDate(event.ingested_at, true)}</Link></td>
            <td><Verdict row={row} /></td>
            {[row.scores?.rf,row.scores?.xgb,row.scores?.l16,row.combined,row.threshold].map((v,i) => <td className="mono" key={i} title={v == null ? undefined : String(v)}>{score(v)}</td>)}
            <td>{row.length == null ? '—' : row.length + '/16' + (row.cold_start ? ' · cold' : '')}</td>
            <td>{ms(row.inference_ms)}</td><td>{ms(row.queue_ms)}</td>
          </tr>
        })}</tbody></table></TableFrame>
        <Pagination page={page} pageSize={data.page_size} total={data.total} hasNext={data.has_next} onPageChange={setPage} /></>}
    </Card>
  </div>
}
