# Intriqo self-hosted release validation

The offline candidate is `0.1.0-rc6` for Linux amd64. It was built from this working tree and validated on Ubuntu 26.04.1 with Docker Engine 29.10.2 and Compose 5.8.1. The Compose archive and the five-image offline archive are in `dist/self-hosted` with `SHA256SUMS`. The secondary `intriqo-native_0.1.0~rc6_amd64.deb` has its own checksum file. No release was published to GitHub or GHCR.

| Check | Result |
| --- | --- |
| Public landing integrity | An empty Git diff against `HEAD` for the existing dashboard source, public assets, default index and Vite config, and shared branding assets. The original frontend build passed. |
| Clean Compose install | All core services started from empty volumes with a separate one-shot migration. Alembic reached revision 0012. PostgreSQL used an unpublished Unix socket and the API passed the existing production least-privilege readiness check. |
| Browser flow | Chromium completed administrator setup, sign-in, dashboard and Events navigation, reload, sign-out, and protected-route redirection. Repeated through a local TLS proxy using the extracted offline bundle and `--pull never`. The HTTPS session used a Secure, HttpOnly, SameSite cookie. The browser requested only the installed origin. |
| Setup and authorization | The disposable Compose smoke test rejected invalid and cross-origin setup requests. Exactly one of two simultaneous valid setup attempts succeeded. It rejected repeated setup, wrong passwords, unauthenticated API calls, a browser token presented as a bearer token, and a replay of the cookie after sign-out. |
| Capture and event delivery | The live sensor processed loopback packets under `NET_RAW`. Launching with all capabilities dropped failed at `pcap_activate` with a permission error. The engine's in-process synthetic test source produced an event that reached PostgreSQL through the durable spool. |
| Existing ML inference | The optional profile reached READY with the unchanged frozen controlled-v2 model. Native feature records from the live loopback session were replayed into a fresh ML container, and a resulting `ML_ANOMALY` was stored in PostgreSQL under the separately scoped ML identity. |
| Restarts and upgrades | A session, an administrator, and the test event survived container removal and recreation. A separate upgrade rehearsal reapplied migration 0012 to a database at revision 0011 while retaining one administrator and one event. The investigation poller reloaded a rotated short-lived credential. |
| Native package | Built the amd64 `.deb`. Installed, upgraded from a local rehearsal package, and purged in an isolated Ubuntu 26.04 container without network access. Manually started the packaged app with its private PostgreSQL cluster, verified readiness and first-run status, and checked worker credential permissions. Dependency imports and `systemd-analyze verify` passed. Package removal retained application data. |
| Test suites | 270 targeted control-plane tests, 157 C++ tests, 32 frontend tests, and 16 ML transport tests passed. The default frontend build, installed frontend build, shell syntax, and Git whitespace checks passed. |
| Public download | The existing Download action points to GitHub Quick Start. The requested public hostname did not resolve from the validation environment, so the hosted click-through and remote publication were outside the verified path. The local archive extraction, checksum, image load, and installation path passed. |

The native systemd boot and service lifecycle on a full OS host remain unverified. The optional ML profile needs operator-supplied frozen model artifacts. The existing landing page, engine, feature extraction, training code, models, datasets, and research artifacts were preserved. The Compose uninstall check removed all containers and named volumes in the disposable offline project.

Landing verification command:

```bash
git diff --exit-code HEAD -- frontend/dashboard/src frontend/dashboard/index.html \
  frontend/dashboard/vite.config.ts frontend/dashboard/public assets
```

## Files changed

- `.github/workflows/self-hosted-release.yml`
- `README.md`
- `control-plane/src/intriqo/api/app.py`
- `control-plane/src/intriqo/api/installed.py`
- `control-plane/src/intriqo/api/installed_auth.py`
- `control-plane/src/intriqo/api/v1/auth.py`
- `control-plane/src/intriqo/api/v1/events.py`
- `control-plane/src/intriqo/auth/browser.py`
- `control-plane/src/intriqo/auth/dependencies.py`
- `control-plane/src/intriqo/auth/installed_credentials.py`
- `control-plane/src/intriqo/auth/rate_limit.py`
- `control-plane/src/intriqo/auth/service.py`
- `control-plane/src/intriqo/auth/tokens.py`
- `control-plane/src/intriqo/config/__init__.py`
- `control-plane/src/intriqo/db/models/auth_token.py`
- `control-plane/src/intriqo/db/session.py`
- `deploy/compose/.gitignore`
- `deploy/compose/Engine.Dockerfile`
- `deploy/compose/Engine.Dockerfile.dockerignore`
- `deploy/compose/compose.source.yaml`
- `deploy/compose/compose.yaml`
- `deploy/compose/intriqo`
- `deploy/compose/migrate.py`
- `deploy/compose/ml-requirements.txt`
- `deploy/compose/ml.sh`
- `deploy/compose/postgres-init.sh`
- `deploy/compose/runtime.Dockerfile`
- `deploy/compose/runtime.Dockerfile.dockerignore`
- `deploy/compose/sensor.sh`
- `deploy/compose/smoke.py`
- `deploy/compose/worker.py`
- `deploy/debian/DEBIAN/postinst`
- `deploy/debian/DEBIAN/postrm`
- `deploy/debian/DEBIAN/prerm`
- `deploy/debian/build.sh`
- `deploy/debian/manage`
- `deploy/debian/native-configure.py`
- `deploy/debian/units/intriqo-native-app.service`
- `deploy/debian/units/intriqo-native-db.service`
- `deploy/debian/units/intriqo-native-sensor.service`
- `deploy/debian/units/intriqo-native-worker@.service`
- `deploy/debian/units/intriqo-native.target`
- `deploy/release.sh`
- `docs/self-hosting-validation.md`
- `docs/self-hosting.md`
- `frontend/dashboard/installed.vite.config.ts`
- `frontend/dashboard/installed/AuthProvider.tsx`
- `frontend/dashboard/installed/api.ts`
- `frontend/dashboard/installed/index.html`
- `frontend/dashboard/installed/main.tsx`
- `frontend/dashboard/installed/tsconfig.json`
- `ml/src/intriqo_ml/ml_transport.py`
