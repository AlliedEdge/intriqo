# Self-host Intriqo

Intriqo runs as a local network intrusion detection system. Its console, accounts, alerts, and optional ML scoring operate independently of the public product website. The distribution uses the existing C++ sensor, PostgreSQL control plane, dashboard pages, and deterministic investigation worker.

## Requirements

The Compose distribution targets a native Linux x86-64 host with Docker Engine 28 or newer, Docker Compose 2.40 or newer, and Python 3 for configuration and optional smoke tests. Use an account authorized to operate Docker. The sensor needs an interface in the host network namespace and permission to observe its traffic. Allow room for the container images, PostgreSQL data, logs, and capture-derived data. Capacity depends on traffic and retention, so size disk and memory for the monitored segment and use a mirror or TAP where appropriate.

The core runtime binds to IPv4 loopback and captures on `lo` by default. A host interface only sees traffic available to that interface. An ordinary switched LAN port generally cannot see unrelated hosts' unicast traffic. Docker bridge capture would see the container namespace instead. The Compose sensor uses Linux host networking and adds `NET_RAW` to an otherwise empty capability set. Promiscuous capture is disabled. Docker Desktop, rootless Docker, ARM, macOS, and Windows are outside the validated distribution. [Docker host networking](https://docs.docker.com/engine/network/drivers/host)

## Download and install

The existing public Download action opens the repository's [Quick Start](https://github.com/AlliedEdge/intriqo#quick-start). A published version includes a Compose archive, checksums, release notes, and version-matched images. Use a release where those assets are available. [GitHub Releases](https://github.com/AlliedEdge/intriqo/releases)

For offline installation, verify the Compose and image archives with `sha256sum --check --ignore-missing SHA256SUMS` and confirm both filenames report OK. Run `docker image load -i` with the image archive as its argument. Export `INTRIQO_OFFLINE=1` for every command that uses the offline installation. Omit `./intriqo pull` and start with `./intriqo up -d --pull never --wait`. The archive supplies all five Linux amd64 images. Install Docker, Compose and Python before isolating the host.

1. Download the Compose archive and `SHA256SUMS` from the same release. Run `sha256sum --check --ignore-missing SHA256SUMS` in the download directory and confirm the Compose archive reports OK. Use the independently reviewed manifest hash when available. Extract the archive and enter the extracted directory.
2. Generate a local configuration and pull the pinned release:

   ```bash
   ./intriqo configure
   ./intriqo pull
   ./intriqo up -d --wait
   ```

3. Open `http://127.0.0.1:8080`. Run `./intriqo setup-code` on the Docker host to display the code. Enter it on the setup screen with an administrator username, email address, and password of at least 14 characters and at most 72 UTF-8 bytes. Sign in with the new credentials. Administrator setup is recorded in PostgreSQL and closes after the first successful initialization.
4. Choose the authorized capture interface. Run `ip -brief link` on the Docker host and edit `INTRIQO_INTERFACE` in `intriqo.env`. Optionally set a libpcap BPF filter with `INTRIQO_CAPTURE_FILTER`. Apply the change with `./intriqo up -d --wait` and check `./intriqo logs sensor` for `capture_ready=true`. Use the console's Events and Health views to monitor ingestion.

Keep `intriqo.env` private. It contains generated database credentials, a signing key, and the setup code. Back it up separately with restricted permissions. PostgreSQL listens on a shared Unix-domain socket and has no network interface in Compose. A one-shot migration service owns the schema. The API uses a separate restricted database role. Sensor events go through a local file and a SQLite spool before entering PostgreSQL. The app, database, spool, and sensor use persistent named volumes. The core can start and operate without the public website after the images are available locally. See [runtime reliability and recovery](runtime-reliability.md) for delivery guarantees, health probes and operator recovery.

The console issues one active browser session per account for 30 minutes by default. Configure the absolute duration with `INTRIQO_SESSION_MINUTES` from 1 to 60. Reloading the browser and restarting the service preserve a valid session. Signing out revokes it. Browser sessions use HttpOnly, SameSite cookies and exact Origin validation on state-changing requests. TLS deployments also set the Secure cookie attribute. Machine consumers can still use the existing bearer API. Session names are scoped to the configured origin so installations on different ports do not replace each other’s cookie. Browsers send cookies by hostname, including to other ports on the same host. Use distinct trusted hostnames or separate browser profiles where another local service is outside the trust boundary. Existing browsers must sign in again after upgrading from the previous cookie name. [OWASP CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

## Local and remote access

For a different local port, adjust `INTRIQO_PORT` and `SELF_HOSTED_ORIGIN` together, for example `8088` and `http://127.0.0.1:8088`. Update `INTRIQO_BIND_HOST` and `INTRIQO_TRUSTED_HOSTS` when using a different loopback address. `INTRIQO_TRUSTED_HOSTS` must also include `127.0.0.1` for the health check and `app` for internal workers.

For a single remote operator, keep the loopback configuration and use SSH forwarding from their machine with `ssh -L 8080:127.0.0.1:8080 operator@server`. Open `http://127.0.0.1:8080` locally. For browser access on a shared network, place a TLS reverse proxy on the Docker host and keep port 8080 on loopback. Set `SELF_HOSTED_ORIGIN` to the exact HTTPS origin, with no trailing slash. Add that hostname to `INTRIQO_TRUSTED_HOSTS`. Preserve the HTTP `Host` and `Origin` headers. Strip `Forwarded` and the `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` headers, which the existing production API rejects. Restrict proxy access to the operators' network.

## Optional existing ML inference

Use the authorized frozen controlled-v2 Isolation Forest v2 model directory. It must contain `model.joblib`, `model_metadata.json`, `threshold.json`, and `feature_schema.json`. The worker checks the frozen model, threshold, metadata, and embedding feature contract before scoring. The release does not distribute model files. Copy the four verified files to a separate operator-controlled directory readable by container UID 10001. Keep the original research artifacts and their permissions in place.

Add these values to `intriqo.env`, substituting the absolute path to the four files:

```dotenv
INTRIQO_FEATURES=true
INTRIQO_MODEL_DIR=/absolute/path/to/frozen-model
```

Run `./intriqo --profile ml pull`, then `./intriqo --profile ml up -d --wait`. Check `./intriqo --profile ml ps` and `./intriqo --profile ml logs ml`. The worker reads the existing `flow_features.v2` stream and submits advisory events with a separate identity. Its decision ledger and per-run output live in the `ml-state` volume. Monitor space used by the feature stream and ML outputs. For deliberate rotation of the feature stream, stop the sensor and worker first, preserve or archive the data as required, and start them together. The deterministic sensor is available without ML.

## From source

From the repository root:

```bash
deploy/compose/intriqo configure
INTRIQO_FROM_SOURCE=1 deploy/compose/intriqo build
deploy/compose/intriqo up -d --no-build --wait
deploy/compose/intriqo setup-code
```

To build the optional ML image, run `INTRIQO_FROM_SOURCE=1 deploy/compose/intriqo --profile ml build`. For the existing host-process research workflow and tests, see [Local Development](local-development.md). The installed console has its own Vite entry and config. The public build still uses `cd frontend/dashboard && npm ci && npm run build` and serves the resulting `dist` from a static host with SPA fallback. Preserve the public site's existing media assets, routes, and hosting settings when deploying it. The public landing route requires no IDS or database services.

## Back up, upgrade, and remove

Back up the Compose configuration and database before upgrading. Store both off-host with restricted permissions. This command reads the database password inside the PostgreSQL container and avoids passing it on the command line:

```bash
umask 077
./intriqo exec -T postgres sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U postgres -Fc intriqo' > intriqo-db.dump
```

Include the capture, spool, and ML volumes in a storage-level backup if they contain evidence or pending data you need. Stop writing services before snapshotting SQLite or JSONL data. Keep the backup as sensitive as the running system.

Download and verify the new release. Reuse the existing Compose project, configuration, and volumes. Keep the same project name, or pass the same `-p PROJECT` to each command if using a custom name. The new bundle supplies the version and image digests. From the new release directory, run the following with the absolute path to the existing config:

```bash
export INTRIQO_CONFIG=/absolute/path/to/intriqo.env
./intriqo pull
./intriqo up -d --wait
./intriqo logs migrate
```

The migration service applies Alembic changes and runtime grants. Check readiness, credentials, and capture after the update. For an incompatible schema change, use the prior release with its pre-upgrade backup. PostgreSQL major-version upgrades require a separate dump and restore or a supported PostgreSQL upgrade procedure. Restoring a database backup requires a clean compatible target with the Intriqo roles installed. Follow the [Compose backup and recovery procedure](compose-recovery.md) for roles, signing configuration, spool, evidence and ML state.

Stop and remove containers with `./intriqo down`. This retains volumes and initialization state. A permanent removal uses `./intriqo --profile ml down --volumes` and deletes the project's database, capture handoff, spool, and ML volumes. Retain exports first if needed. Delete the private config separately after verifying the backups.

For troubleshooting, run `./intriqo ps -a` and `./intriqo logs postgres migrate app sensor spool investigation`. If an optional ML worker repeatedly exits, check file permissions, feature streaming, and the frozen artifact paths. If the API cannot authenticate to an existing database, restore the original configuration before retrying. Generating new secrets alone cannot change existing PostgreSQL passwords.

## Native Linux package

The secondary `intriqo-native` package is prepared for Ubuntu 26.04 amd64 with Python 3.14, PostgreSQL 18 and systemd. It ships the deterministic IDS, app, and investigation worker. Use Compose for the optional ML profile. Verify the native package against the release manifest before installing.

```bash
sudo apt install /absolute/path/to/artifacts/intriqo-native_0.1.0-rc10_amd64.deb
sudo intriqo-native configure
sudo intriqo-native setup-code
```

Replace the example filename with the exact name from the release manifest. Candidate downloads use a hyphen before the rc number. The internal Debian version uses a tilde so candidates sort before the stable version.

The package uses `intriqo-native.target`, keeps configuration in `/etc/intriqo-native`, and keeps data in `/var/lib/intriqo-native` and `/var/lib/intriqo-native-db`. To change the capture interface, edit `/etc/intriqo-native/sensor.env` and restart the sensor with `sudo systemctl restart intriqo-native-sensor.service`. To change the UI port, update the application origin and port in `app.env` and the worker URL and port in `worker.env`, then restart `intriqo-native.target`. Use `sudo journalctl -u intriqo-native-app.service` for app diagnostics. Back up the private PostgreSQL cluster and configuration before installing a newer package. A package upgrade stops the target, replaces the binaries and wheel environment, migrates the database, and restarts an enabled target. `sudo apt remove intriqo-native` stops the services and preserves configuration and data. A systemd-host lifecycle test is required before this secondary artifact is ready for public distribution.

## Release artifacts

The candidate includes a digest-pinned Compose archive, an offline Linux amd64 image archive, the Ubuntu amd64 native package, SHA-256 manifests, image manifests, SPDX SBOMs, and source provenance. The native package requires the operating system dependencies before offline installation. For its lifecycle and retained data see the [native operations guide](native-operations.md).

Pinned base images and dependency inputs reduce build variability. OS package repositories remain live inputs, and image metadata and SBOM generation can vary. Keep the original accepted artifacts and their manifest for repeat deployments.
