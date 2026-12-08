# Phase 8.6B — RC5 Release Acceptance

**Status:** CONDITIONAL — corrections verified in repository; physical RC5 acceptance NOT RUN  
**Date:** 2026-12-08  
**Git HEAD:** `c431af4` (main)  
**Release candidate:** `intriqo-0.1.0-rc5-linux-x86_64.tar.gz`  
**SHA-256:** `3be0df7c172c365d4baf4540540a48081a8f2f17e7f10850baf87b0b8c21c21d`  
**Size:** 7,506,796 bytes  
**Engine SHA-256:** `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db` (unchanged)

Physical RC3 acceptance remains valid and is recorded in `docs/phase-8.6B-reconciliation.md`.  
Physical RC5 acceptance has NOT been performed. The operator must run `upgrade-rc3-to-rc5.sh`
and `verify-deployment.sh` on the Dell before claiming physical RC5 acceptance.

---

## 1. Corrections Applied (RC4 → RC5)

### Fix A — Startup dependency ordering

**Problem:** `ExecStartPost` polled `/live` (process alive) rather than `/ready` (database, migrations, privileges, security triggers). No PostgreSQL readiness gate existed. Workers depended on `intriqo-renew.service` being *active* but not on its first cycle completing.

**Changes:**
- `intriqo-api.service`: added `ExecStartPre` polling `pg_isready -h 127.0.0.1 -p 15432` (12 × 5 s, 60 s total); changed `ExecStartPost` to poll `/ready` until `{"status":"ready"}` (18 × 5 s, 90 s total); `TimeoutStartSec=180`
- New `scripts/check-renew-complete.sh`: parses the renewal status file, verifies all 5 subjects evaluated with no failures and `min_expiry_seconds > 0`, polls up to 90 s
- `intriqo-worker@.service` and `intriqo-spool.service`: added `ExecStartPre=check-renew-complete.sh` before the credential freshness check

**Verified:** `check-renew-complete.sh` smoke-tested: good status accepted, expired credentials rejected, failed subjects rejected. `pg_isready` and `/ready` confirmed present in multi-line continuation of `ExecStartPre`/`ExecStartPost`. Live gate behaviour requires Dell systemd — BLOCKED.

---

### Fix B — asyncpg SSL connection settings

**Problem:** `provision-credentials.sh` appended `?ssl=false` to `DATABASE_URL`. This was incorrect: `session.py` already sets `connect_args["ssl"] = False` via Python's `ssl` module for `DATABASE_TRANSPORT=local`. The URL query parameter `ssl` (not `sslmode`) is not recognised by the existing stripping code and would survive as an unrecognised asyncpg option.

**Finding (audit):** `session.py` has always been correct. `connect_args["ssl"] = False` for local transport; `ssl.create_default_context(cafile=...)` for `verify-full`. The URL parameter approach was an unnecessary and potentially harmful workaround.

**Changes:**
- `provision-credentials.sh`: removed the `?ssl=false` URL mutation step (Step 8), replaced with an explanatory comment
- New `control-plane/tests/unit/test_db_transport.py`: 6 tests verify `local→ssl=False` (Python bool), `sslmode=disable` rejected, `sslmode=verify-full` accepted, `verify-full→ssl.SSLContext`, `verify-full` not `False`, `sslmode` stripped from URL

**Verified:** All 6 tests pass. `test_local_loopback_uses_ssl_false` confirms `connect_args["ssl"] is False` (Python bool, not string, not URL param).

---

### Fix C1 — Spool credential file access

**Finding (audit):** `intriqo-spool.py` already re-reads from `cfg.credential_file` path using `pathlib.Path.read_text()` on every `get_token()` call. No inode is cached. After atomic rename, the new inode is at the same path and `read_text()` returns the new content. No code change needed for the inode behaviour.

**Additional correctness fix found:** The 401 retry comparison used `cfg.token` (startup env value, never updated after first renewal) instead of `_current_token` (the last-used value). After the first renewal, `cfg.token != _current_token`, causing unnecessary retries on every subsequent 401.

**Changes:**
- `scripts/intriqo-spool.py`: 401 retry comparison changed to `reloaded != previous_token` (saves `_current_token` before calling `get_token()`)
- 3 new tests in `TestCredentialReload`: path-based read confirmed, 401 retries with refreshed token, no spurious retry when file unchanged

**Verified:** All 3 tests pass.

---

### Fix C2 — Renewal reload failure persistence

**Problem:** `_renew_entry` did not track whether `systemctl kill` succeeded. If the service was inactive, `reload_failed` was never set, `entry.attempts` was reset to 0, and the signal was never retried. `systemctl kill` without `--kill-whom=main` sent the signal to the entire service cgroup, not just the main process.

**Changes:**
- `scripts/intriqo-renew.py`: `ServiceEntry` gains `reload_failed: bool` field; `_should_renew` returns `True` when `reload_failed=True` even if token is fresh; `_reload_service` adds `--kill-whom=main`; `_renew_entry` sets `entry.reload_failed = not reload_ok`; new reload-only path: when `reload_failed=True`, retry signal without issuing a new token
- 5 new tests in `TestReloadFailurePersistence`: flag set on failure, `_should_renew` triggers on flag, flag cleared on success, no trigger when cleared+fresh, `--kill-whom=main` confirmed in command

**Verified:** 27 total renewal security tests pass.

---

### Fix C3 — 15-minute token lifetime restored

**Problem:** RC4 changed `SERVICE_TOKEN_EXPIRE_MINUTES` from 15 to 60. The justification was "allow time for startup" — but `check-renew-complete.sh` (Fix A) and `check-credential-fresh.sh` (RC4 Fix 10) together guarantee workers start with fresh credentials. The extended lifetime was not needed and reduces the security margin.

**Changes:**
- `provision-credentials.sh`: `SERVICE_TOKEN_EXPIRE_MINUTES=15` restored; explanatory comment added documenting why the RC4 change was reverted
- Runbook Step 6 updated to say 15 minutes

---

### Fix D — Backup/restore security and correctness

**Problems:** No dedicated backup account; `PGPASSWORD` env var used (visible in `/proc`); no `--single-transaction` on restore; no DB name validation; no hard storage limit distinct from time-based retention.

**Changes:**
- `provision-users.sh`: `intriqo-backup` account added
- `create-layout.sh`: `/var/lib/intriqo/backups/` owned `intriqo-backup:intriqo-backup 700`
- `intriqo-backup.service`: `User=intriqo-backup` (not root); `EnvironmentFile=` for DATABASE_URL only
- `backup-database.sh`: writes `~/.pgpass` (temp dir, `chmod 700`; file `chmod 600`), exports `PGPASSFILE`, never sets `PGPASSWORD`, unsets password variables immediately; dual storage bounds: `INTRIQO_BACKUP_RETENTION_DAYS=30` (time-based) AND `INTRIQO_BACKUP_MAX_BYTES=5GiB` (hard limit — removes oldest backups to stay within bound)
- `restore-database.sh`: `--owner-password` parameter; writes `.pgpass` for both superuser and owner credentials; validates target DB name against `^[a-zA-Z][a-zA-Z0-9_]*$`; `--single-transaction --exit-on-error`; inline post-restore verification (migration head, row counts, 6 security triggers); prints mandatory post-restore action list
- `preflight.sh`: `intriqo-backup` added to service account checks

---

### Fix E — Upgrade/rollback for physically-corrected RC3

**Problem:** Previous runbook assumed stock RC3. The Dell has a hand-patched RC3 with existing service identities, existing `INTRIQO_AGENT_TOKEN` in worker files, CA at `/etc/intriqo/ca-private/`, and local manual corrections.

**Changes:**
- New `scripts/deployment/upgrade-rc3-to-rc5.sh`: inventories systemd drop-ins, `/opt/intriqo/local/`, operator DB Compose override, detects CA at `/etc/intriqo/ca-private/`; requires explicit pre-upgrade backup confirmation; saves rollback manifest; calls `install.sh`; does NOT re-provision identities, rotate signing key, or touch credentials
- New `scripts/deployment/rollback-rc5-to-rc3.sh`: reads rollback manifest; restores all systemd unit files from the previous release directory; updates symlink; reloads systemd; explicitly states it does NOT restore a database snapshot; prints schema compatibility warning

---

### Fix F — Evidence reconciliation

**Problems in `phase-8.6B-reconciliation.md`:**
1. The 857/851 distinction was not explained. 851 is test function count; 857 is JUnit XML entry count (subtests counted separately).
2. Synthetic event timestamps were described as "reflecting current generation time" — incorrect. RC3 physical deployment observed fixed 2023 timestamps compiled into the C++ engine binary.
3. Four implementation status rows lacked precise phase/test references.
4. The `/live` → `/ready` remaining blocker was stale (RC5 corrects this).

**Changes:** All four corrected in `docs/phase-8.6B-reconciliation.md`.

---

## 2. Test Results

### New tests in RC5

| New test class | File | Tests | Purpose |
|---|---|---|---|
| `TestLocalTransportSSL` | `test_db_transport.py` | 3 | Confirm `ssl=False` bool for loopback |
| `TestVerifyFullTransportSSL` | `test_db_transport.py` | 2 | Confirm `ssl.SSLContext` for verify-full |
| `TestURLParameterHandling` | `test_db_transport.py` | 1 | Confirm `sslmode` stripped from URL |
| `TestReloadFailurePersistence` | `test_renewal_security.py` | 5 | reload_failed flag, --kill-whom=main |
| `TestCredentialReload` | `test_spool_delivery.py` | 3 | Path-based read, 401 retry, comparison fix |

### Regression suite (RC5)

| Suite | Test functions | Passed | Skipped | Failed | JUnit entries |
|---|---|---|---|---|---|
| Control-plane unit | 153 | 153 | 0 | 0 | 153 |
| Control-plane integration + security | 346 | 338 | 8 | 0 | 346 |
| Agents unit | 366 | 366 | 0 | 0 | 372 |
| **Total** | **865** | **857** | **8** | **0** | **871** |

JUnit XMLs: `docs/evaluation/phase86a/junit-cp-unit-rc5.xml`, `junit-cp-integration-rc5.xml`, `junit-agents-unit-rc5.xml`.

Increase from RC4 (839 functions): +14 from new Fix B/C1/C2 tests.  
8 skipped: live LLM tests (`INTRIQO_RUN_LIVE_LLM_TESTS=1` required).

---

## 3. Rehearsal (extracted from `/tmp/intriqo-rc5-rehearsal/`)

| Result | Count |
|---|---|
| PASS | 23 |
| FAIL (actual) | 0 |
| BLOCKED (requires Dell systemd/root) | 5 |

Three apparent failures during rehearsal were confirmed false positives:
- `^ExecStartPre` grep misses multi-line continuation — `pg_isready` confirmed present in continuation (verified by `sed`)
- `^ExecStartPost` grep misses multi-line continuation — `/ready` confirmed present in continuation
- `DROP DATABASE` grep matches a comment saying "does NOT restore a database snapshot" — rollback correctly refuses DB restoration

The 5 blocked checks require live systemd on the Dell: PostgreSQL readiness gate, `/ready` gate, `check-renew-complete.sh` gate, `intriqo-backup` user effectiveness, `--kill-whom=main` targeting.

---

## 4. Release Artifact

| Property | Value |
|---|---|
| Archive | `intriqo-0.1.0-rc5-linux-x86_64.tar.gz` |
| SHA-256 | `3be0df7c172c365d4baf4540540a48081a8f2f17e7f10850baf87b0b8c21c21d` |
| Size | 7,506,796 bytes |
| Staged files | 265 |
| Engine SHA-256 | `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db` (unchanged from RC3 baseline) |
| Git HEAD at build | `467aab8` |
| New files vs RC4 | `scripts/check-renew-complete.sh`, `scripts/deployment/upgrade-rc3-to-rc5.sh`, `scripts/deployment/rollback-rc5-to-rc3.sh` |

---

## 5. Remaining Blockers (require Dell access)

None of these require code changes. All are confirmed correct in the repository.

| Item | What to verify on Dell | Status |
|---|---|---|
| PostgreSQL readiness gate | `journalctl -u intriqo-api` shows "PostgreSQL ready" before Uvicorn starts | BLOCKED |
| `/ready` gate delays workers | Workers start only after `intriqo-api` posts "ready" to journal | BLOCKED |
| `check-renew-complete.sh` gates workers | Workers fail to start until renew supervisor completes first cycle | BLOCKED |
| `intriqo-backup` account effective | `systemctl status intriqo-backup.service` shows `User=intriqo-backup` | BLOCKED |
| `--kill-whom=main` targets only main PID | SIGHUP arrives only at worker main process, not child threads | BLOCKED |
| Automatic backup timer qualified | Enable timer, trigger manual run, verify `.pgpass` used (no `PGPASSWORD` in env), verify 30-day and 5 GiB limits | NOT RUN |
| Full disaster recovery | Restore from backup to isolated DB, reapply grants, verify triggers | NOT RUN |

---

## 6. Upgrade Procedure for the Dell (RC3 → RC5)

The Dell has a physically-corrected RC3 deployment. Use `upgrade-rc3-to-rc5.sh` which is specifically written for this reality.

**Preconditions (all true for Dell as of 2026-12-08):**
- Five service identities already exist in the database
- Worker credential files already contain `INTRIQO_AGENT_TOKEN`
- CA material at `/etc/intriqo/ca-private/`
- PostgreSQL 17 container running independently

**Procedure:**

```bash
# 0. Transfer rc5 archive and verify
scp dist/releases/intriqo-0.1.0-rc5-linux-x86_64.tar.gz \
    dist/releases/intriqo-0.1.0-rc5-linux-x86_64.tar.gz.sha256 \
    <user>@<dell-host>:~
ssh <user>@<dell-host> 'sha256sum -c ~/intriqo-0.1.0-rc5-linux-x86_64.tar.gz.sha256'

# 1. Extract
mkdir -p ~/intriqo-rc5
tar -xzf ~/intriqo-0.1.0-rc5-linux-x86_64.tar.gz -C ~/intriqo-rc5
cd ~/intriqo-rc5/intriqo-0.1.0-rc5-linux-x86_64

# 2. Run upgrade script (interactive — requires backup confirmation)
sudo INTRIQO_VERSION=0.1.0-rc5 bash scripts/deployment/upgrade-rc3-to-rc5.sh
```

The upgrade script will:
1. Inventory and report local overrides (systemd drop-ins, `/opt/intriqo/local/`, DB Compose override)
2. Detect CA at `/etc/intriqo/ca-private/` (no CA rotation)
3. Prompt for pre-upgrade backup confirmation
4. Stop INTRIQO services
5. Save a rollback manifest to `/opt/intriqo/releases/.rollback-*.txt`
6. Run `install.sh` for RC5
7. Start services

**After upgrade:**
```bash
bash scripts/deployment/verify-deployment.sh
# If verify passes:
sudo systemctl enable intriqo.target
```

---

## 7. Rollback Procedure (RC5 → previous RC3)

```bash
sudo bash /opt/intriqo/releases/0.1.0-rc5/scripts/deployment/rollback-rc5-to-rc3.sh
```

The rollback script reads the manifest saved during upgrade, restores all systemd unit files from the previous release directory, updates the symlink, and reloads systemd. It does **not** restore a database snapshot. The database schema (migration 0011) is forward-only — if RC3 code is incompatible, restore from the pre-upgrade backup:

```bash
bash scripts/deployment/restore-database.sh \
    --backup-file /var/lib/intriqo/backups/<pre-upgrade-backup>.pgdump \
    --target-db intriqo_restore_test \
    --owner-user intriqo_owner \
    --owner-password <pw>
```

Consult the DBA before any schema restoration. Never restore over live production data.

---

## 8. Items Not Qualified in RC5

These are carried forward from RC4 with accurate status:

| Item | Status |
|---|---|
| Hard JSONL storage bounds and safe rotation | IMPLEMENTED Phase 8.6A. NOT re-tested in RC5. |
| Durable spool cursor and crash recovery | IMPLEMENTED Phase 8.4. NOT re-tested in RC5. |
| Canonical event duplicate verification | IMPLEMENTED Phase 8.5. NOT re-tested in RC5. |
| API raw JWT isolation | IMPLEMENTED Phase 8.6A. Covered by `test_engine_credential_and_renewal_status_isolation`. |
| Synthetic engine event timestamps | KNOWN LIMITATION — fixed 2023 values compiled into C++ binary. Not fixed in RC5. |
| Automatic backup timer | NOT ENABLED on Dell. Manual backup verified during RC3 deployment. |
| Full end-to-end disaster recovery | NOT EXERCISED on production database. |
| Worker/capture heartbeat | No heartbeat mechanism. Workers monitored via systemd restart + renewal status file. |
| Dashboard UI polish | Not a deployment blocker. |
