import { request } from '@/api/client'
import type { Paginated } from '@/types/api'
export interface PolicyDecision {
  decision_id: string; action_request_id: string; policy_version: string; evaluated_at: string
  action_request_hash: string; policy_hash: string; context_hash: string; approval_id: string | null
  result: { decision: 'ALLOW' | 'DENY' | 'HUMAN_APPROVAL'; reasons: string[]; reviewer_role: string; execution_permitted: false }
}
export interface Review {
  approval_id: string; status: string; required_role: string; expires_at: string
  action_request_hash: string; policy_hash: string; context_hash: string; execution_permitted: false
  decision_id: string | null; decision_hash: string | null; incident_id: string; finding_id: string
  sandbox_summary: boolean; requested_by: string; created_at: string; reviewed_at: string | null
  reviewer_reference: string | null; can_review: boolean; execution_id?: string | null
}
export interface SandboxReceipt {
  execution_id: string
  status: 'SUCCEEDED' | 'FAILED'
  revalidated_decision: 'ALLOW'
  executed_at: string
  summary: { incident_id: string; detector: string; incident_status: string; incident_severity: string } | null
}
const id = encodeURIComponent
export const policyApi = {
  history: (finding: string, page = 1) => request<Paginated<PolicyDecision>>(`/policies/findings/${id(finding)}/decisions?page=${page}&page_size=25`),
  evaluate: (finding: string) => request<{items: PolicyDecision[]}>(`/policies/findings/${id(finding)}/evaluate`, {method:'POST'}),
  requestReview: (decision: string) => request<Review>(`/policies/decisions/${id(decision)}/approval`, {method:'POST'}),
  review: (approval: string) => request<Review>(`/policies/approvals/${id(approval)}`),
  submit: (review: Review, choice: 'APPROVE' | 'REJECT') => request<Review>(`/policies/approvals/${id(review.approval_id)}/review`, {method:'POST', body:{action_request_hash:review.action_request_hash, policy_hash:review.policy_hash, context_hash:review.context_hash, decision_hash:review.decision_hash ?? undefined, choice}}),
  queue: (state: string, page: number, signal: AbortSignal) => request<Paginated<Review>>(`/policies/approvals?state=${id(state)}&page=${page}`, {signal}),
  exportSummary: (review: Review) => request<SandboxReceipt>(`/sandbox/decisions/${id(review.decision_id!)}/execute`, {
    method: 'POST', body: {
      decision_hash: review.decision_hash,
      action_request_hash: review.action_request_hash,
      policy_hash: review.policy_hash,
      context_hash: review.context_hash,
      approval_id: review.approval_id,
      parameters: { incident_id: review.incident_id, profile: 'redacted_summary.v1' },
    },
  }),
  receipt: (execution: string) => request<SandboxReceipt>(`/sandbox/executions/${id(execution)}`),
}
export function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
}
export function reportPayloads(evidence: Array<Record<string, unknown>>) {
  return evidence.map(item => record(item.attributes)).filter(item => ['response_report.v1','correlation_graph.v1','threat_intelligence_evidence.v1'].includes(String(item.schema_version)))
}
