import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { tasksApi } from '@/api'
import { useAuth } from '@/app/providers/AuthProvider'
import { Button, Card, SectionHeading } from '@/components/ui'
import type { Finding } from '@/types/api'
import { policyApi, record, reportPayloads, type PolicyDecision, type Review } from './policy'

export function SpecialistWorkflow({finding}: {finding: Finding}) {
  const {user} = useAuth()
  const [decisions, setDecisions] = useState<PolicyDecision[]>([])
  const [reviews, setReviews] = useState<Record<string, Review>>({})
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [page, setPage] = useState(1)
  const [queuedTask, setQueuedTask] = useState('')
  const [next, setNext] = useState(false)
  const reports = reportPayloads(finding.evidence)
  const response = reports.find(r => r.schema_version === 'response_report.v1')
  const human = user?.role === 'ADMIN' || user?.role === 'ANALYST'
  async function load() {
    const result = await policyApi.history(finding.finding_id, page)
    setDecisions(result.items); setNext(result.has_next)
  }
  useEffect(() => {
    if (!response) return
    let active = true
    policyApi.history(finding.finding_id, page).then(result => {if(active) {setDecisions(result.items); setNext(result.has_next); setError('')}}).catch(() => {if(active) setError('Policy history unavailable. Check your access and server configuration.')})
    return () => {active = false}
  }, [finding.finding_id, page, Boolean(response)])
  async function run(operation: () => Promise<void>) {
    setBusy(true); setError('')
    try {await operation()} catch {setError('Operation rejected or unavailable. Refresh and check the current policy, proposal expiry and reviewer permissions.')}
    finally {setBusy(false)}
  }
  async function refreshReview(review: Review) {
    const fresh = await policyApi.review(review.approval_id)
    setReviews(old => ({...old, [fresh.approval_id]: fresh}))
  }
  return <Card className="panel">
    <SectionHeading title="Specialist analysis and authorization" description="Inspect specialist findings, policy decisions and human reviews." />
    {human && finding.event_id && finding.incident_id && <section><h3>Specialist follow-up</h3><p>Queue a scoped task for an enrolled worker. This does not execute a security response.</p>{(['THREAT_INTEL','CORRELATION','RESPONSE'] as const).map(kind=><Button key={kind} disabled={busy} onClick={()=>void run(async()=>{const task=await tasksApi.create({task_type:kind,description:`Review ${kind} context for incident ${finding.incident_id}`,event_id:finding.event_id!,incident_id:finding.incident_id!});setQueuedTask(task.task_id)})}>{kind==='THREAT_INTEL'?'Queue intelligence':kind==='CORRELATION'?'Queue correlation':'Queue response assessment'}</Button>)}{queuedTask && <Link to={`/tasks/${encodeURIComponent(queuedTask)}`}>Inspect queued task</Link>}</section>}
    {error && <p role="alert">{error}</p>}
    {reports.map((report, index) => <details className="evidence-item" key={index} open={report.schema_version === 'response_report.v1'}>
      <summary>{report.schema_version === 'correlation_graph.v1' ? 'Correlation relationships, hypotheses and observed-event timeline' : report.schema_version === 'response_report.v1' ? 'Response recommendations and risk assessment' : 'Intelligence source assertions and derived assessment'}</summary>
      {report.schema_version === 'response_report.v1' && Array.isArray(report.actions) && report.actions.map((value, i) => {const a=record(value); return <section key={i}><h3>{String(a.action_type)}</h3><p>{String(a.recommendation_status)} · Operational risk: {String(a.operational_risk)} · Security risk: {String(a.security_risk)}</p><p>{a.action_type === 'EXPORT_INCIDENT_SUMMARY' ? 'Sandbox report proposal.' : 'Execution support: ' + String(a.execution_support) + '.'} Human approval required: {String(a.human_approval_required)}.</p><pre className="json-block">{JSON.stringify(a,null,2)}</pre></section>})}
      {report.schema_version === 'correlation_graph.v1' && <>
        <h3>Observed-event timeline</h3>
        {Array.isArray(report.timeline) && <ol>{report.timeline.map((value,i)=>{const row=record(value);return <li key={i}><strong>{String(row.timestamp ?? 'Unknown time')}</strong> · {String(row.event_type ?? row.event_ref ?? 'Observation')} · Ordering: {String(row.ordering ?? 'Unknown')}<pre className="json-block">{JSON.stringify(row,null,2)}</pre></li>})}</ol>}
        <h3>Correlation graph relationships</h3>
        <p>Edges describe observed relationships or explicit hypotheses, not proven causality or attacker identity.</p>
        {Array.isArray(report.relationships) && <div className="table-scroll"><table><thead><tr><th>Source</th><th>Relationship</th><th>Target</th><th>Classification</th></tr></thead><tbody>{report.relationships.map((value,i)=>{const edge=record(value);return <tr key={i}><td>{String(edge.source ?? edge.source_id ?? '')}</td><td>{String(edge.relationship_type ?? edge.type ?? '')}</td><td>{String(edge.target ?? edge.target_id ?? '')}</td><td>{String(edge.classification ?? '')}</td></tr>})}</tbody></table></div>}
      </>}
      <pre className="json-block">{JSON.stringify(report,null,2)}</pre>
    </details>)}
    {response && <>
      <h3>Policy decisions</h3>{human && <Link to="/approvals">Approval queue</Link>}<p>Historical decisions require fresh evaluation. An approved human review cannot override DENY. ALLOW does not mean executed.</p>
      {human && <Button disabled={busy} onClick={() => void run(async () => {await policyApi.evaluate(finding.finding_id); await load()})}>Evaluate all proposals</Button>}
      {!decisions.length && <p>No policy records loaded. This does not grant authorization.</p>}
      {decisions.map(d => <section className="evidence-item" key={d.decision_id}>
        <h3>{d.result.decision} · {d.action_request_id}</h3><p>Policy {d.policy_version} · {d.evaluated_at}</p>
        <p>{d.result.reasons.join(', ') || 'All evaluated conditions passed.'}</p>
        <Link to={`/audit?resource_id=${encodeURIComponent(d.decision_id)}`}>Decision audit history</Link>
        {human && <Button disabled={busy} onClick={() => void run(async () => {const r=await policyApi.requestReview(d.decision_id); await refreshReview(r)})}>Open or request human review</Button>}
        {d.approval_id && <Button disabled={busy} onClick={() => void run(async () => {const r=await policyApi.review(d.approval_id!); setReviews(old=>({...old,[r.approval_id]:r}))})}>Refresh linked review</Button>}
      </section>)}
      <Button disabled={busy || page===1} onClick={()=>setPage(page-1)}>Previous decisions</Button><Button disabled={busy || !next} onClick={()=>setPage(page+1)}>Next decisions</Button>
      {Object.values(reviews).map(r=><section className="evidence-item" key={r.approval_id}><h3>Human review: {r.status}</h3><p>Required role: {r.required_role} · Expires: {r.expires_at}</p><p>Server checks reviewer identity, separation of duties and exact proposal/policy/context hashes.</p><Link to={`/audit?resource_id=${encodeURIComponent(r.approval_id)}`}>Review audit history</Link>
        {r.can_review && human && <>{(['APPROVE','REJECT'] as const).map(choice=><Button key={choice} disabled={busy} onClick={()=>void run(async()=>{await policyApi.submit(r,choice); await refreshReview(r); await load()})}>{choice==='APPROVE' ? 'Approve proposal' : 'Reject proposal'}</Button>)}</>}
      </section>)}
    </>}
  </Card>
}
