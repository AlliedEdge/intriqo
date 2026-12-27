# Approval workflow report

The global **Approvals** page lists bounded, paginated reviews from the existing policy database. **Pending** is the default view. Operators can filter approved, rejected, expired and invalidated reviews. Each row links to the originating incident, response finding and append-only review history. Expanding **Decision binding** shows the decision ID and the decision, ActionRequest, policy and context hashes.

## Request and review

1. Open the response finding and evaluate its persisted proposals. Request human review on the sandbox proposal's `HUMAN_APPROVAL` decision.
2. Sign in as a different authorized reviewer and open **Approvals**. Select the proposal and record **Approve** or **Reject**. The queue shows read-only rows for a requester's own proposals.
3. For an approved sandbox proposal, an administrator may separately choose **Export sandbox summary**. The executor revalidates the proposal and writes a receipt on success or a recorded handler failure. Use **View receipt** and its audit link to inspect the result.

Administrators can access both reviewer tiers. Analysts see queue entries for analyst review and can review an eligible request from another identity. Agent service identities have no queue or execution access. The server checks account activity, reviewer role, membership in service identities, requester identity and proposal submitter identity. Approval requests and terminal review choices are serialized by PostgreSQL. A second review of the same approval returns its current status without adding a second review choice.

The queue projects expiry and stale policy generation from the stored row, policy state and server clock. Opening or acting on a review loads the source again and can persist audited expiration or invalidation. A context change can therefore first surface on a review or execution attempt even if a list row appeared pending or approved. The approval record binds the immutable originating decision and its policy generation. Migration `0012` backfills the originating decision for existing requests when the append-only audit and row hashes match. Unrecoverable historical provenance is shown as unavailable and cannot authorize a sandbox action.

A reviewer may still acknowledge a legacy blocked proposal through the original finding-scoped review flow. The blocked proposal remains denied. Sandbox approval is a one-shot review record, and the UI requires a separate administration action to attempt execution.

[Approval service](../../control-plane/src/intriqo/services/policy_service.py) · [Dashboard](../../frontend/dashboard/src/features/ApprovalQueue.tsx) · [Demonstration guide](FYP_DEMONSTRATION_GUIDE.md)

The disposable schema upgrade linked a seeded historical request to the decision referenced by its audit record while preserving the pending state. [Migration transcript](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/legacy-migration.log)
