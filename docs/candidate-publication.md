# Publish a reviewed Intriqo release candidate

Work on the reviewed commit in AlliedEdge/intriqo. The workflow only accepts prerelease tags of the form `vMAJOR.MINOR.PATCH-rcN`. Dispatch runs a rehearsal with read-only repository permissions. Promotion consumes the artifact of a specific successful rehearsal for that commit.

## Hosted controls checklist

Make these changes only with explicit owner authorization. Confirm each setting with read-only inspection before allowing the first promotion.

- **Environment**. In repository **Settings → Environments**, create or verify `candidate-publication`. Under **Deployment branches and tags**, choose **Selected branches and tags** and add a **tag** rule `v*-rc*`. Keep the workflow's stricter version check in place.
- **Reviewers**. Under **Deployment protection rules**, require an independent reviewer or release team. Select **Prevent self-review** and clear **Allow administrators to bypass configured protection rules**. Confirm a candidate job waits for review and the triggering actor cannot approve it. Do not test by pushing an unauthorized tag.
- **Tag rulesets**. In **Settings → Rules → Rulesets**, create active tag rulesets for `v*-rc*`. Restrict tag creation to authorized release operators via the creation ruleset's bypass list. Apply update and deletion restrictions in an independent active ruleset without granting the creation bypass there. Verify the candidate tag resolves to the reviewed commit and protect the reviewed workflow on the default branch.
- **Immutable releases**. In **Settings → General → Releases**, enable release immutability and confirm the API reports it enabled before publication. This applies to future releases.
- **GHCR permissions**. For existing packages under `ghcr.io/alliededge/intriqo/{app,engine,worker,ml}`, verify repository inheritance or grant AlliedEdge/intriqo **Write** under each package's **Manage Actions access** settings. For a new package, verify AlliedEdge organization policy allows the repository workflow to create it. Reserve tag writes for the protected publisher and authorized release operators, and keep outside writers away from reviewed tags. Keep `packages: write` and `contents: write` in the protected publisher job. Registry visibility is a separate owner decision.
- **Environment secrets**. After independent review, set `INTRIQO_APPROVED_RUN` and `INTRIQO_APPROVED_MANIFEST` on `candidate-publication` only. Use the successful rehearsal run ID and the 64-character SHA-256 of that exact run's `SHA256SUMS`. Check repository and organization secrets for duplicate names. Clear the environment values after promotion.

An administrator can inspect the environment with `gh api repos/AlliedEdge/intriqo/environments/candidate-publication`, the environment tag policy with `gh api repos/AlliedEdge/intriqo/environments/candidate-publication/deployment-branch-policies`, inherited rulesets with `gh api 'repos/AlliedEdge/intriqo/rulesets?includes_parents=true'`, release immutability with `gh api repos/AlliedEdge/intriqo/immutable-releases`, and package access through the GitHub package settings. Local shell and registry tests establish workflow behavior. Approval, bypass prevention, hosted tag protection and package permissions must be verified in GitHub.

[GitHub environment protection](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) · [Tag rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository) · [Release immutability](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes) · [GHCR package access](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

## Approved promotion

1. Submit the branch for review and merge it through the repository's normal protections. With owner authorization, dispatch **Self-hosted release candidate** on the reviewed commit. Record the run and source revision. Download its immutable `intriqo-candidate` workflow artifact. If it expires, build and accept a new candidate.
2. Verify `SHA256SUMS` and independently accept the **exact** hosted Compose archive, images and native package. A local candidate can have different bytes. Record the accepted run and the SHA-256 of its reviewed `SHA256SUMS`. Verify installation in a clean environment and the native package in a full Ubuntu 26.04 amd64 VM.
3. Obtain explicit owner approval for the candidate tag push, GHCR uploads and GitHub prerelease. Create an annotated `vMAJOR.MINOR.PATCH-rcN` tag on the reviewed commit and push only that tag. The independent reviewer checks the exact tag, commit, run and manifest digest before approving the protected job.
4. Promotion verifies the current GitHub tag target, the approved run and manifest, and the image inventory. It probes each registry tag through the Distribution API. Missing tags can be uploaded, matches are reused, and conflicts or authorization errors stop promotion. The workflow serializes its own attempts for the same tag. Registry and release permissions must prevent competing writers during promotion.

## Recovery

A new draft is bound to the GitHub Actions bot, repository, tag, source revision, approved run and checksum manifest. Promotion discovers drafts and published releases with the authenticated releases list. Restart the same approved promotion after a transport interruption. The job can resume a matching draft, reuse uploaded assets whose GitHub-provided SHA-256 and size match the reviewed files, and add missing assets. It checks the complete inventory before publishing. A published release, unauthorized or ambiguous draft, unexpected asset, incomplete asset, missing digest or conflicting digest stops the job. It never replaces or deletes an existing asset.

GitHub may leave an incomplete `starter` asset after an upload error. The workflow stops on this state. Have an authorized release maintainer inspect the draft and decide whether to abandon the candidate or seek separate owner approval for manual cleanup. Keep verified assets intact. For a published release, use a new candidate version if anything needs to change.

[GitHub release API](https://docs.github.com/en/rest/releases/releases) · [GitHub release asset states and digests](https://docs.github.com/en/rest/releases/assets#upload-a-release-asset) · [Distribution manifest API](https://distribution.github.io/distribution/spec/api/)

## Public confirmation

Registry visibility and DNS changes require separate owner approval. After any approved publication, complete an anonymous installation from the live Download link using a fresh, credential-free Docker configuration. Verify the manifest against the independent digest, pull pinned images, install, set up the console and verify capture. Record the results before closing H4. Stable v0.1.0 is outside this workflow.
