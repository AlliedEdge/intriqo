export interface DocCodeBlock {
  title?: string
  language?: 'bash' | 'dotenv' | 'text'
  code: string
}

export interface DocTable {
  headers: string[]
  rows: string[][]
}

export interface DocSection {
  id: string
  heading: string
  paragraphs?: string[]
  bullets?: string[]
  ordered?: string[]
  codeBlocks?: DocCodeBlock[]
  table?: DocTable
  note?: string
}

export interface DocPageData {
  slug: string
  category: string
  title: string
  description: string
  sourcePath: string
  sections: DocSection[]
}

export const DOC_CATEGORIES = [
  'Getting Started',
  'Installation',
  'Configuration & Security',
  'Operations & ML',
  'Reference & Community',
] as const

export const DOC_PAGES: DocPageData[] = [
  {
    slug: 'quick-start',
    category: 'Getting Started',
    title: 'Overview and Quick Start',
    description: 'Introduction to self-hosted Intriqo and the fastest verified paths to run it.',
    sourcePath: 'README.md & docs/self-hosting.md',
    sections: [
      {
        id: 'overview',
        heading: 'What is Intriqo',
        paragraphs: [
          'Intriqo is a self-hosted network intrusion detection system (IDS) and security operations console. Its C++20 sensor, PostgreSQL control plane, deterministic investigation worker, and operator console run independently on your own infrastructure.',
          'Each installed instance initializes its own administrator account locally and operates without any dependency on the public product website.',
        ],
      },
      {
        id: 'compose-quick-start',
        heading: 'Docker Compose Quick Start',
        paragraphs: [
          'For a self-hosted Linux x86-64 installation, download the Compose archive and SHA256SUMS from GitHub Releases, verify the checksum, and start the stack.',
        ],
        ordered: [
          'Verify the downloaded Compose archive with sha256sum --check --ignore-missing SHA256SUMS and extract it.',
          'Generate local configuration, pull pinned images, and start the services.',
          'Open http://127.0.0.1:8080 in your browser and retrieve your one-time setup code.',
        ],
        codeBlocks: [
          {
            title: 'Verify and start with Docker Compose',
            language: 'bash',
            code: `sha256sum --check --ignore-missing SHA256SUMS
./intriqo configure
./intriqo pull
./intriqo up -d --wait
./intriqo setup-code`,
          },
        ],
        note: 'Administrator setup is recorded in PostgreSQL and closes permanently after the first successful initialization.',
      },
      {
        id: 'source-quick-start',
        heading: 'Host-Process Developer Quick Start',
        paragraphs: [
          'If you are building from source for local development or evaluation, use the documented host-process workflow from the repository root.',
        ],
        codeBlocks: [
          {
            title: 'Build and launch from source',
            language: 'bash',
            code: `python3 -m venv control-plane/.venv
control-plane/.venv/bin/pip install -e 'control-plane[dev]' -e 'agents[dev]' -e 'ml[dev]'
(cd frontend/dashboard && npm ci)
cmake -S . -B build/intriqo-runtime-release -DCMAKE_BUILD_TYPE=Release -DINTRIQO_BUILD_TESTS=ON
cmake --build build/intriqo-runtime-release --parallel
cp .env.example .env
./scripts/start-intriqo.sh
./scripts/status-intriqo.sh
./scripts/smoke-intriqo.sh`,
          },
        ],
      },
    ],
  },
  {
    slug: 'requirements',
    category: 'Getting Started',
    title: 'System Requirements',
    description: 'Supported platforms, container engine versions, and host capture requirements.',
    sourcePath: 'docs/self-hosting.md & docs/local-development.md',
    sections: [
      {
        id: 'compose-requirements',
        heading: 'Docker Compose Distribution',
        bullets: [
          'Native Linux x86-64 host.',
          'Docker Engine 28 or newer and Docker Compose 2.40 or newer.',
          'Python 3 for configuration and optional smoke tests.',
          'An account authorized to operate Docker.',
          'A host network interface in the host network namespace with permission to observe traffic (use a mirror or TAP where appropriate).',
        ],
        note: 'Docker Desktop, rootless Docker, ARM, macOS, and Windows are outside the validated distribution.',
      },
      {
        id: 'native-requirements',
        heading: 'Ubuntu Native Package (intriqo-native)',
        bullets: [
          'Ubuntu 26.04 amd64.',
          'PostgreSQL 18 (postgresql-18, postgresql-client-18).',
          'Python 3.14 and python3.14-venv.',
          'systemd, libpcap0.8t64, ca-certificates, adduser, util-linux, procps.',
        ],
      },
      {
        id: 'source-requirements',
        heading: 'Building from Source',
        bullets: [
          'CMake 3.24 or newer and a C++20 compiler.',
          'Python 3.10 or newer.',
          'Node.js 20 or newer and npm.',
          'libpcap-dev on Debian/Ubuntu for live packet capture and PCAP replay (offline synthetic mode does not require libpcap).',
        ],
      },
    ],
  },
  {
    slug: 'docker-compose',
    category: 'Installation',
    title: 'Docker Compose Installation',
    description: 'Step-by-step installation using the digest-pinned Linux Compose release bundle.',
    sourcePath: 'docs/self-hosting.md',
    sections: [
      {
        id: 'download-verify',
        heading: 'Download and Verify',
        paragraphs: [
          'Download the Compose archive and SHA256SUMS from the same GitHub Release. Run checksum verification in the download directory and confirm the archive reports OK before extracting.',
        ],
        codeBlocks: [
          {
            title: 'Verify release archive',
            language: 'bash',
            code: `sha256sum --check --ignore-missing SHA256SUMS`,
          },
        ],
      },
      {
        id: 'configure-start',
        heading: 'Configure and Start',
        paragraphs: [
          'Extract the archive, enter the extracted directory, generate a local intriqo.env configuration, pull the pinned images, and start the stack.',
        ],
        codeBlocks: [
          {
            title: 'Configure, pull, and start',
            language: 'bash',
            code: `./intriqo configure
./intriqo pull
./intriqo up -d --wait`,
          },
        ],
      },
      {
        id: 'first-launch-setup',
        heading: 'First-Launch Administrator Setup',
        paragraphs: [
          'Open http://127.0.0.1:8080 in your browser. Retrieve the host setup code and enter it on the setup screen with an administrator username, email address, and password (14 to 72 UTF-8 bytes).',
        ],
        codeBlocks: [
          {
            title: 'Display setup code',
            language: 'bash',
            code: `./intriqo setup-code`,
          },
        ],
        note: 'Keep intriqo.env private. It contains generated database credentials, a signing key, and the setup code.',
      },
      {
        id: 'from-source-compose',
        heading: 'Building Compose Images from Source',
        paragraphs: [
          'From the repository root, you can build and run the Compose stack directly from source.',
        ],
        codeBlocks: [
          {
            title: 'Build and start Compose from source',
            language: 'bash',
            code: `deploy/compose/intriqo configure
INTRIQO_FROM_SOURCE=1 deploy/compose/intriqo build
deploy/compose/intriqo up -d --no-build --wait
deploy/compose/intriqo setup-code`,
          },
        ],
      },
    ],
  },
  {
    slug: 'ubuntu-native',
    category: 'Installation',
    title: 'Native Ubuntu Installation',
    description: 'Install and operate the secondary intriqo-native systemd package on Ubuntu 26.04 amd64.',
    sourcePath: 'docs/self-hosting.md & docs/native-operations.md',
    sections: [
      {
        id: 'native-overview',
        heading: 'Overview',
        paragraphs: [
          'The secondary intriqo-native package targets Ubuntu 26.04 amd64 with PostgreSQL 18, Python 3.14, and systemd. It ships the deterministic IDS sensor, FastAPI control plane, and investigation worker, bundling the Python wheels for its runtime.',
          'Use the Docker Compose distribution if you require the optional ML scoring profile.',
        ],
      },
      {
        id: 'native-install',
        heading: 'Build and Install the Package',
        codeBlocks: [
          {
            title: 'Build and install intriqo-native',
            language: 'bash',
            code: `deploy/debian/build.sh 0.1.0 dev /absolute/path/to/artifacts
sudo apt install /absolute/path/to/artifacts/intriqo-native_0.1.0_amd64.deb
sudo intriqo-native configure
sudo intriqo-native setup-code`,
          },
        ],
      },
      {
        id: 'native-paths',
        heading: 'Systemd Units and Directories',
        bullets: [
          'Systemd target: intriqo-native.target.',
          'Configuration, setup code, and signing key: /etc/intriqo-native.',
          'Capture, spool, and staged Python runtime: /var/lib/intriqo-native.',
          'PostgreSQL cluster data: /var/lib/intriqo-native-db.',
        ],
        codeBlocks: [
          {
            title: 'Check status and logs',
            language: 'bash',
            code: `sudo intriqo-native status
sudo journalctl -u intriqo-native-app.service`,
          },
        ],
      },
    ],
  },
  {
    slug: 'offline-installation',
    category: 'Installation',
    title: 'Offline Installation',
    description: 'Air-gapped installation using verified Compose and Linux amd64 image archives.',
    sourcePath: 'docs/self-hosting.md & docs/native-operations.md',
    sections: [
      {
        id: 'offline-compose',
        heading: 'Offline Compose Installation',
        paragraphs: [
          'Install Docker Engine, Docker Compose, and Python 3 before isolating the host. Transfer the Compose archive, the offline Linux amd64 image archive, and SHA256SUMS to the target host.',
        ],
        ordered: [
          'Verify both archives with sha256sum --check --ignore-missing SHA256SUMS and confirm both filenames report OK.',
          'Load the five Linux amd64 images with docker image load -i.',
          'Export INTRIQO_OFFLINE=1 for every command that uses the offline installation.',
          'Omit ./intriqo pull and start with ./intriqo up -d --pull never --wait.',
        ],
        codeBlocks: [
          {
            title: 'Offline Compose workflow',
            language: 'bash',
            code: `sha256sum --check --ignore-missing SHA256SUMS
docker image load -i intriqo-images-linux-amd64.tar
export INTRIQO_OFFLINE=1
./intriqo configure
./intriqo up -d --pull never --wait
./intriqo setup-code`,
          },
        ],
      },
      {
        id: 'offline-native',
        heading: 'Offline Native Ubuntu Package',
        paragraphs: [
          'The intriqo-native .deb package bundles the Python wheels for its runtime. Ensure the Ubuntu OS dependencies (ca-certificates, libpcap0.8t64, postgresql-18, postgresql-client-18, python3.14, python3.14-venv, systemd) are installed before performing an offline apt install.',
        ],
      },
    ],
  },
  {
    slug: 'configuration',
    category: 'Configuration & Security',
    title: 'Configuration',
    description: 'Environment variables, ports, origins, and trusted hosts for self-hosted deployments.',
    sourcePath: 'docs/self-hosting.md & docs/local-development.md',
    sections: [
      {
        id: 'compose-env',
        heading: 'Compose Configuration (intriqo.env)',
        paragraphs: [
          'Running ./intriqo configure generates intriqo.env with database credentials, a signing key, and the first-run setup code. Back up this file with restricted permissions (mode 0600).',
        ],
        table: {
          headers: ['Variable', 'Purpose'],
          rows: [
            ['INTRIQO_INTERFACE', 'Host network interface observed by the C++ sensor (default: lo).'],
            ['INTRIQO_CAPTURE_FILTER', 'Optional libpcap BPF filter expression.'],
            ['INTRIQO_PORT', 'Host port bound by the console and API (default: 8080).'],
            ['INTRIQO_BIND_HOST', 'Bind address (default: 127.0.0.1).'],
            ['SELF_HOSTED_ORIGIN', 'Exact browser origin without trailing slash (e.g. http://127.0.0.1:8080).'],
            ['INTRIQO_TRUSTED_HOSTS', 'Allowed Host headers; must include 127.0.0.1 and app for internal workers.'],
            ['INTRIQO_SESSION_MINUTES', 'Browser session duration from 1 to 60 minutes (default: 30).'],
            ['INTRIQO_SPOOL_MAX_EVENTS', 'Outstanding spool queue limit in Compose (default: 50,000).'],
          ],
        },
      },
      {
        id: 'native-env',
        heading: 'Native Package Configuration',
        paragraphs: [
          'On native Ubuntu installations, configuration lives under /etc/intriqo-native. Update app.env and worker.env together if you change the UI port or origin, then restart intriqo-native.target.',
        ],
      },
    ],
  },
  {
    slug: 'network-capture',
    category: 'Configuration & Security',
    title: 'Network Capture',
    description: 'Configuring host interfaces, mirror/TAP visibility, and BPF capture filters.',
    sourcePath: 'docs/self-hosting.md',
    sections: [
      {
        id: 'capture-model',
        heading: 'Host Network Visibility',
        paragraphs: [
          'The core runtime binds to IPv4 loopback and captures on lo by default. A host interface only sees traffic available to that interface; an ordinary switched LAN port generally cannot see unrelated hosts’ unicast traffic. Size disk and memory for the monitored segment and use a mirror or TAP where appropriate.',
          'The Compose sensor uses Linux host networking and adds NET_RAW to an otherwise empty capability set. Promiscuous capture is disabled.',
        ],
      },
      {
        id: 'select-interface',
        heading: 'Selecting an Authorized Capture Interface',
        paragraphs: [
          'List available host interfaces, set INTRIQO_INTERFACE in intriqo.env (or /etc/intriqo-native/sensor.env on native installs), and apply the change.',
        ],
        codeBlocks: [
          {
            title: 'Inspect interfaces and verify capture readiness',
            language: 'bash',
            code: `ip -brief link
# Edit INTRIQO_INTERFACE (and optional INTRIQO_CAPTURE_FILTER) in intriqo.env
./intriqo up -d --wait
./intriqo logs sensor`,
          },
        ],
        note: 'Confirm capture_ready=true appears in the sensor logs.',
      },
    ],
  },
  {
    slug: 'authentication-remote-access',
    category: 'Configuration & Security',
    title: 'Authentication and Remote Access',
    description: 'Session cookies, CSRF protection, SSH tunneling, and TLS reverse-proxy setup.',
    sourcePath: 'docs/self-hosting.md',
    sections: [
      {
        id: 'session-security',
        heading: 'Browser Sessions and Credentials',
        paragraphs: [
          'The console issues one active browser session per account for 30 minutes by default (configurable via INTRIQO_SESSION_MINUTES from 1 to 60). Reloading the browser and restarting the service preserve a valid session; signing out revokes it.',
          'Browser sessions use HttpOnly, SameSite cookies and exact Origin validation on state-changing requests. TLS deployments also set the Secure cookie attribute. Session names are scoped to the configured origin.',
        ],
      },
      {
        id: 'ssh-tunnel',
        heading: 'Single Remote Operator (SSH Forwarding)',
        paragraphs: [
          'Keep the loopback binding on the server and forward port 8080 over SSH from the operator workstation.',
        ],
        codeBlocks: [
          {
            title: 'SSH port forward',
            language: 'bash',
            code: `ssh -L 8080:127.0.0.1:8080 operator@server`,
          },
        ],
      },
      {
        id: 'reverse-proxy',
        heading: 'Shared Network (TLS Reverse Proxy)',
        bullets: [
          'Place a TLS reverse proxy on the Docker host and keep port 8080 bound to loopback.',
          'Set SELF_HOSTED_ORIGIN to the exact HTTPS origin with no trailing slash.',
          'Add that hostname to INTRIQO_TRUSTED_HOSTS (while keeping 127.0.0.1 and app).',
          'Preserve HTTP Host and Origin headers.',
          'Strip Forwarded, X-Forwarded-For, X-Forwarded-Host, and X-Forwarded-Proto headers, which the production API rejects.',
        ],
      },
    ],
  },
  {
    slug: 'events-investigations',
    category: 'Operations & ML',
    title: 'Events and Investigations',
    description: 'How detections flow from the C++ sensor through the spool, control plane, and findings.',
    sourcePath: 'docs/self-hosting.md & docs/runtime-reliability.md',
    sections: [
      {
        id: 'delivery-pipeline',
        heading: 'Event Delivery Boundary',
        paragraphs: [
          'Sensor events pass through a retained local handoff file and a durable SQLite spool (with WAL and full synchronization) before entering PostgreSQL. Delivery from the spool to PostgreSQL is at-least-once for valid records with idempotent ingestion by event ID.',
          'The API uses a restricted database role, while a one-shot migration service owns the schema.',
        ],
      },
      {
        id: 'investigation-workflow',
        heading: 'Incidents, Investigations, and Findings',
        bullets: [
          'Detections ingested from the sensor create typed SecurityEvent records and correlated incidents.',
          'Investigation workers claim tasks via persisted task leases (5-minute default lease) and produce structured findings with evidence provenance.',
          'Policy boundaries evaluate proposed actions separately from agent observations; human review and approval are required where configured.',
        ],
      },
    ],
  },
  {
    slug: 'optional-ml',
    category: 'Operations & ML',
    title: 'Optional ML Configuration',
    description: 'Enabling the frozen controlled-v2 Isolation Forest v2 advisory scoring worker.',
    sourcePath: 'docs/self-hosting.md',
    sections: [
      {
        id: 'ml-artifacts',
        heading: 'Required Frozen Model Artifacts',
        paragraphs: [
          'The release does not distribute model files. Copy the four verified frozen controlled-v2 Isolation Forest v2 files to an operator-controlled directory readable by container UID 10001:',
        ],
        bullets: [
          'model.joblib',
          'model_metadata.json',
          'threshold.json',
          'feature_schema.json',
        ],
      },
      {
        id: 'ml-enable',
        heading: 'Enable the Compose ML Profile',
        paragraphs: [
          'Add the feature flags to intriqo.env and start the ml Compose profile. The deterministic sensor remains available without ML.',
        ],
        codeBlocks: [
          {
            title: 'intriqo.env settings',
            language: 'dotenv',
            code: `INTRIQO_FEATURES=true
INTRIQO_MODEL_DIR=/absolute/path/to/frozen-model`,
          },
          {
            title: 'Pull and start ML profile',
            language: 'bash',
            code: `./intriqo --profile ml pull
./intriqo --profile ml up -d --wait
./intriqo --profile ml ps
./intriqo --profile ml logs ml`,
          },
        ],
      },
    ],
  },
  {
    slug: 'system-health',
    category: 'Operations & ML',
    title: 'System Health',
    description: 'Readiness probes, operational monitoring endpoints, and component checks.',
    sourcePath: 'docs/runtime-reliability.md & docs/native-operations.md',
    sections: [
      {
        id: 'health-endpoints',
        heading: 'Health Endpoints and Commands',
        table: {
          headers: ['Signal', 'Meaning'],
          rows: [
            ['/live', 'API process can answer.'],
            ['/ready', 'Control-plane dependencies are ready. Identifies scope in X-Intriqo-Scope.'],
            ['/operational', 'Combined status returning 200 when API, sensor, spool, and investigation pass (plus ML if enabled), or 503 otherwise.'],
            ['Console /system-health', 'Signed-in operator view of component checks.'],
            ['./intriqo up -d --wait', 'Startup checks and Docker health verdicts (120-second default wait).'],
          ],
        },
      },
      {
        id: 'component-checks',
        heading: 'Component Readiness Criteria',
        bullets: [
          'Sensor: requires capture activation acknowledgement and a live packet socket on the configured interface.',
          'Spool: requires a recent heartbeat (20-second max age), working authentication, and API reachability.',
          'Investigation: reflects recent queue polling and execution progress.',
          'ML (when enabled): checks feature-reader progress, ingestion credential, and advisory delivery outcome.',
        ],
      },
    ],
  },
  {
    slug: 'backup-recovery',
    category: 'Operations & ML',
    title: 'Backup, Upgrades and Recovery',
    description: 'Safe PostgreSQL backups, volume snapshots, release upgrades, and restoration.',
    sourcePath: 'docs/self-hosting.md & docs/compose-recovery.md',
    sections: [
      {
        id: 'backup-procedure',
        heading: 'Capture a Recovery Point',
        paragraphs: [
          'Back up intriqo.env (mode 0600) and dump the PostgreSQL database before upgrading or snapshotting storage. Stop evidence writers before snapshotting SQLite or JSONL volumes.',
        ],
        codeBlocks: [
          {
            title: 'Stop writers, dump PostgreSQL, and resume',
            language: 'bash',
            code: `./intriqo stop sensor spool investigation app
umask 077
./intriqo exec -T postgres sh -e -c \\
  'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U postgres -Fc intriqo' > intriqo-db.dump
./intriqo up -d --wait`,
          },
        ],
      },
      {
        id: 'upgrade-procedure',
        heading: 'Upgrading a Compose Release',
        paragraphs: [
          'Download and verify the new release, then point INTRIQO_CONFIG at your existing intriqo.env and reuse the same Compose project name so existing volumes and state are preserved.',
        ],
        codeBlocks: [
          {
            title: 'Upgrade existing Compose deployment',
            language: 'bash',
            code: `export INTRIQO_CONFIG=/absolute/path/to/intriqo.env
./intriqo pull
./intriqo up -d --wait
./intriqo logs migrate`,
          },
        ],
      },
      {
        id: 'removal',
        heading: 'Stopping and Removing',
        bullets: [
          './intriqo down stops and removes containers while retaining volumes and initialization state.',
          './intriqo --profile ml down --volumes permanently deletes the database, capture, spool, and ML volumes.',
          'On Ubuntu native installs, sudo apt remove intriqo-native stops services while preserving /etc/intriqo-native, /var/lib/intriqo-native, and /var/lib/intriqo-native-db.',
        ],
      },
    ],
  },
  {
    slug: 'troubleshooting',
    category: 'Operations & ML',
    title: 'Troubleshooting',
    description: 'Diagnosing startup, spool backlog, database auth, and capture issues.',
    sourcePath: 'docs/self-hosting.md & docs/runtime-reliability.md',
    sections: [
      {
        id: 'inspect-logs',
        heading: 'Inspect Service Status and Logs',
        codeBlocks: [
          {
            title: 'Compose diagnostics',
            language: 'bash',
            code: `./intriqo ps -a
./intriqo logs postgres migrate app sensor spool investigation
./intriqo exec -T spool cat /spool/status.json`,
          },
        ],
      },
      {
        id: 'common-issues',
        heading: 'Common Operational Issues',
        bullets: [
          'Database authentication failure: restore the original intriqo.env configuration; generating new secrets alone cannot change existing PostgreSQL passwords.',
          'ML worker exiting repeatedly: verify file permissions for container UID 10001, INTRIQO_FEATURES=true, and all four frozen model paths.',
          'Spool quarantine or overflow: inspect /spool/status.json and SQLite rows with state=\'QUARANTINED\' or rejected_input; preserve payloads before clearing.',
          'Native package migration failure: resolve the database or configuration error first, then run sudo dpkg --configure intriqo-native.',
        ],
      },
    ],
  },
  {
    slug: 'architecture-developer',
    category: 'Reference & Community',
    title: 'Architecture and Developer Documentation',
    description: 'Monorepo subsystem boundaries, typed contracts, and local verification.',
    sourcePath: 'README.md & CONTRIBUTING.md',
    sections: [
      {
        id: 'monorepo-layout',
        heading: 'Modular Monorepo Layout',
        table: {
          headers: ['Directory', 'Responsibility'],
          rows: [
            ['engine/', 'C++20 IDS detection core (CMake, GoogleTest): packet capture, protocol parsing, flow tracking, feature extraction, and SecurityEvent generation.'],
            ['control-plane/', 'Python FastAPI platform owning authentication, RBAC, domain services, audit logging, and engine/agent coordination.'],
            ['agents/', 'Python multi-agent investigation platform executing through structured, validated tools.'],
            ['contracts/', 'Versioned JSON Schemas (SecurityEvent, AgentTask, AgentResult, ActionRequest, PolicyDecision).'],
            ['frontend/', 'React + TypeScript operator console and separated public product site.'],
            ['ml/', 'Anomaly model training, controlled evaluation, and locked inference tooling.'],
          ],
        },
      },
      {
        id: 'test-suites',
        heading: 'Running Subsystem Tests',
        codeBlocks: [
          {
            title: 'Verify engine, agent, and control-plane suites',
            language: 'bash',
            code: `make test-engine
make test-agents
make test-control-plane`,
          },
        ],
      },
    ],
  },
  {
    slug: 'contributing-releases',
    category: 'Reference & Community',
    title: 'Contributing and Release Notes',
    description: 'Architectural principles for contributors and documented release history.',
    sourcePath: 'CONTRIBUTING.md & CHANGELOG.md',
    sections: [
      {
        id: 'contributing',
        heading: 'Architectural Principles for Contributors',
        ordered: [
          'Maintain strict subsystem boundaries across the modular monorepo.',
          'Keep packet and flow processing in C++20 without mixing auth or workflow logic.',
          'Enforce typed cross-boundary contracts from contracts/.',
          'Never bypass policy boundaries: security agents propose actions; deterministic policy rules authorize them.',
        ],
      },
      {
        id: 'release-0-1-0',
        heading: 'Release 0.1.0 Summary',
        paragraphs: [
          'Release 0.1.0 introduced the hybrid C++20 / Python architecture, FastAPI control plane, multi-agent investigation platform, React SOC dashboard, versioned cross-boundary schemas, Architecture Decision Records (ADR-001 through ADR-006), and human-in-the-loop policy scaffolding.',
        ],
      },
    ],
  },
]

export function getDocPage(slug?: string): DocPageData {
  if (!slug) return DOC_PAGES[0]
  return DOC_PAGES.find((page) => page.slug === slug) ?? DOC_PAGES[0]
}
