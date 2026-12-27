import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/providers/AuthProvider'
import {
  Button, Card, EmptyState, ErrorState, KeyValue, LoadingRows, PageHeader,
  Pagination, SectionHeading, StatusBadge, TableFrame,
} from '@/components/ui'
import { useApi } from '@/hooks/useApi'
import { formatDate, shortId } from '@/lib/format'
import { policyApi, type Review, type SandboxReceipt } from './policy'

const states = ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'INVALIDATED', 'ALL'] as const

export function ApprovalQueue() {
  const { user } = useAuth()
  const [state, setState] = useState<string>('PENDING')
  const [page, setPage] = useState(1)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [receipt, setReceipt] = useState<SandboxReceipt | null>(null)
  const query = useApi((signal) => policyApi.queue(state, page, signal), `${state}:${page}`)
  const isAdmin = user?.role === 'ADMIN'

  async function act(operation: () => Promise<void>) {
    setWorking(true)
    setError('')
    setMessage('')
    try {
      await operation()
      query.refresh()
    } catch {
      setError('The operation was rejected or unavailable. Refresh to see the current review state.')
    } finally {
      setWorking(false)
    }
  }

  function review(row: Review, choice: 'APPROVE' | 'REJECT') {
    void act(async () => {
      const result = await policyApi.submit(row, choice)
      setMessage(`Review status is ${result.status.toLowerCase()}.`)
    })
  }

  return <div className="page-stack">
    <PageHeader title="Approvals" eyebrow="Governance"
      description="Review response proposals and inspect their decision bindings."
      actions={<Button variant="secondary" size="sm" icon="refresh" onClick={query.refresh}>Refresh</Button>} />
    <Card className="filter-card">
      <div className="filter-field">
        <label htmlFor="approval-state">Review status</label>
        <select id="approval-state" value={state} onChange={(event) => { setState(event.target.value); setPage(1) }}>
          {states.map((choice) => <option value={choice} key={choice}>{choice}</option>)}
        </select>
      </div>
    </Card>
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {query.loading && !query.data && <Card className="panel"><LoadingRows columns={5} /></Card>}
    {query.error && <ErrorState message="The approval queue is unavailable." onRetry={query.refresh} />}
    {query.data && <Card className="panel">
      {query.data.items.length === 0 ? <EmptyState title="No matching reviews" description="Choose another review status to see its history." /> :
        <TableFrame><table className="data-table">
          <thead><tr><th>Proposal</th><th>Incident</th><th>Review</th><th>Expires</th><th>Actions</th></tr></thead>
          <tbody>{query.data.items.map((row) => <tr key={row.approval_id}>
            <td>
              <Link to={`/findings/${encodeURIComponent(row.finding_id)}`}>
                {row.sandbox_summary ? 'Redacted incident summary' : 'Response proposal'}
              </Link>
              <details className="inline-details"><summary>Decision binding</summary>
                <dl className="key-value-grid">
                  <KeyValue label="Decision" value={row.decision_id || 'Unavailable'} mono />
                  <KeyValue label="Decision hash" value={row.decision_hash || 'Unavailable'} mono />
                  <KeyValue label="Action hash" value={row.action_request_hash} mono />
                  <KeyValue label="Policy hash" value={row.policy_hash} mono />
                  <KeyValue label="Context hash" value={row.context_hash} mono />
                </dl>
              </details>
            </td>
            <td><Link to={`/incidents/${encodeURIComponent(row.incident_id)}`}>{shortId(row.incident_id, 16)}</Link></td>
            <td>
              <StatusBadge status={row.status} />
              <small className="table-subtext">Requested by {row.requested_by} · {row.required_role} reviewer</small>
              {row.reviewed_at && <small className="table-subtext">Reviewed {formatDate(row.reviewed_at, true)}</small>}
              <Link className="table-subtext" to={`/audit?resource_id=${encodeURIComponent(row.approval_id)}`}>Review history</Link>
            </td>
            <td>{formatDate(row.expires_at, true)}</td>
            <td>
              {row.can_review && <>
                <Button disabled={working} size="sm" onClick={() => review(row, 'APPROVE')}>Approve</Button>
                <Button disabled={working} size="sm" variant="secondary" onClick={() => review(row, 'REJECT')}>Reject</Button>
              </>}
              {isAdmin && row.execution_id &&
                <Button disabled={working} size="sm" variant="secondary"
                  onClick={() => void act(async () => setReceipt(await policyApi.receipt(row.execution_id!)))}>
                  View receipt
                </Button>}
              {isAdmin && !row.execution_id && row.status === 'APPROVED' && row.sandbox_summary &&
                row.decision_id && row.decision_hash &&
                <Button disabled={working} size="sm" onClick={() => void act(async () => setReceipt(await policyApi.exportSummary(row)))}>
                  Export sandbox summary
                </Button>}
            </td>
          </tr>)}</tbody>
        </table></TableFrame>}
      <Pagination page={query.data.page} pageSize={query.data.page_size} total={query.data.total}
        hasNext={query.data.has_next} onPageChange={setPage} />
    </Card>}
    {receipt && <Card className="panel">
      <SectionHeading title="Sandbox execution receipt"
        description="Redacted report stored in the demonstration sandbox." />
      <dl className="key-value-grid">
        <KeyValue label="Status" value={<StatusBadge status={receipt.status} />} />
        <KeyValue label="Revalidated policy" value={receipt.revalidated_decision} />
        <KeyValue label="Recorded" value={formatDate(receipt.executed_at, true)} />
        {receipt.summary && <KeyValue label="Detector" value={receipt.summary.detector} />}
      </dl>
      <Link to={`/audit?resource_id=${encodeURIComponent(receipt.execution_id)}`}>Execution audit history</Link>
    </Card>}
  </div>
}
