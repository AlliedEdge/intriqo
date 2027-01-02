import { useEffect, useRef, type ReactNode } from 'react'
import { GridPulse } from '@/components/GridPulse'
import { SignalGlobe } from '@/components/SignalGlobe'
import BeamWordmarkFooter from '@/components/layout/BeamWordmarkFooter'
import { Icon } from '@/components/ui'
import { ArchitectureExplorer } from './ArchitectureExplorer'
import { LandingHero } from './LandingHero'
import { PacketToFindings } from './PacketToFindings'

const GITHUB_URL = 'https://github.com/AlliedEdge/intriqo'
const RELEASES_URL = `${GITHUB_URL}/releases`
const DOCS_URL = `${GITHUB_URL}/tree/main/docs`

function Reveal({ children, className = '' }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const element = ref.current
    if (!element || typeof IntersectionObserver === 'undefined') {
      element?.classList.add('is-visible')
      return
    }
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          element.classList.add('is-visible')
          observer.unobserve(element)
        }
      },
      { rootMargin: '0px 0px -8% 0px', threshold: 0.08 },
    )
    observer.observe(element)
    return () => observer.disconnect()
  }, [])

  return <div ref={ref} className={`reveal ${className}`}>{children}</div>
}

function ExternalLink({ href, children, className = '' }: { href: string; children: ReactNode; className?: string }) {
  return (
    <a className={className} href={href} target="_blank" rel="noreferrer">
      {children}
    </a>
  )
}

function Capability({
  icon,
  index,
  title,
  copy,
}: {
  icon: 'network' | 'server' | 'bot' | 'shield' | 'activity' | 'layers'
  index: string
  title: string
  copy: string
}) {
  return (
    <article className="capability">
      <div className="capability-top">
        <span className="capability-icon"><Icon name={icon} size={20} /></span>
        <span className="capability-index">{index}</span>
      </div>
      <h3>{title}</h3>
      <p>{copy}</p>
    </article>
  )
}

function DownloadCard({
  icon,
  label,
  title,
  copy,
  command,
  href,
  linkLabel = 'Read setup',
}: {
  icon: 'code' | 'layers' | 'terminal'
  label: string
  title: string
  copy: string
  command: string
  href: string
  linkLabel?: string
}) {
  return (
    <article className="download-card">
      <div className="download-card-top">
        <span className="capability-icon"><Icon name={icon} size={19} /></span>
        <span className="card-label">{label}</span>
      </div>
      <h3>{title}</h3>
      <p>{copy}</p>
      <code>{command}</code>
      <ExternalLink href={href} className="inline-link">
        {linkLabel} <Icon name="arrow-up-right" size={14} />
      </ExternalLink>
    </article>
  )
}

function DocGuideCard({
  badge,
  title,
  summary,
  steps,
  command,
  href,
  linkLabel,
}: {
  badge: string
  title: string
  summary: string
  steps: string[]
  command: string
  href: string
  linkLabel: string
}) {
  return (
    <article className="doc-guide-card">
      <div className="doc-guide-head">
        <span className="card-label">{badge}</span>
        <h3>{title}</h3>
        <p>{summary}</p>
      </div>
      <ol className="doc-guide-steps">
        {steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <pre className="doc-guide-code"><code>{command}</code></pre>
      <ExternalLink href={href} className="inline-link">
        {linkLabel} <Icon name="arrow-up-right" size={14} />
      </ExternalLink>
    </article>
  )
}

export function LandingPage() {
  return (
    <div className="public-site">
      <LandingHero />

      <main>
        <PacketToFindings />

        <section id="product" className="public-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <Reveal>
              <div className="section-intro" data-grid-avoid>
                <p className="eyebrow">PACKET TO FINDING</p>
                <h2>A clear path from packet to finding.</h2>
                <p>Each layer has a defined responsibility and a typed handoff, so detection, investigation, policy, and audit records remain connected.</p>
              </div>
            </Reveal>
            <Reveal className="reveal-delay-1">
              <div className="capability-grid" data-grid-avoid>
                <Capability icon="network" index="01" title="C++ detection" copy="IPv4 parsing, TCP/UDP/ICMP handling, flow tracking, and deterministic port-scan detection." />
                <Capability icon="layers" index="02" title="SecurityEvent" copy="A typed JSON handoff carries detected network signals from the IDS into the rest of the SOC." />
                <Capability icon="server" index="03" title="Control plane" copy="FastAPI services connect authenticated events, incidents, tasks, findings, and audit logs." />
                <Capability icon="bot" index="04" title="Investigation" copy="The multi-agent design routes evidence through investigation tasks toward structured findings." />
                <Capability icon="shield" index="05" title="Auditability" copy="Policy decisions and operator-facing records keep the path from event to finding inspectable." />
              </div>
            </Reveal>
          </div>
        </section>

        <ArchitectureExplorer />

        <section id="get-intriqo" className="public-section download-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <Reveal>
              <div className="section-intro" data-grid-avoid>
                <p className="eyebrow">GET STARTED</p>
                <h2>Run the control plane where you work.</h2>
                <p>Download verified release bundles from GitHub Releases or build from source to run the self-hosted IDS, PostgreSQL control plane, and console on your own infrastructure.</p>
              </div>
            </Reveal>
            <Reveal className="reveal-delay-1">
              <div className="download-grid" data-grid-avoid>
                <DownloadCard
                  icon="layers"
                  label="RELEASE BUNDLE"
                  title="Docker Compose release"
                  copy="Download the digest-pinned Compose archive and SHA256SUMS for Linux x86-64 hosts with Docker 28+ and Compose 2.40+."
                  command="./intriqo configure && ./intriqo pull && ./intriqo up -d --wait"
                  href={RELEASES_URL}
                  linkLabel="Open GitHub Releases"
                />
                <DownloadCard
                  icon="terminal"
                  label="UBUNTU PACKAGE"
                  title="Native systemd package"
                  copy="Install intriqo-native on Ubuntu 26.04 amd64 with PostgreSQL 18, Python 3.14, and systemd service units."
                  command="sudo apt install ./intriqo-native_0.1.0_amd64.deb"
                  href={`${GITHUB_URL}/blob/main/docs/native-operations.md`}
                  linkLabel="Native operations guide"
                />
                <DownloadCard
                  icon="code"
                  label="SOURCE"
                  title="Build from repository"
                  copy="Clone the repository and run the documented C++, Python, and Node.js build and runtime scripts."
                  command="git clone https://github.com/AlliedEdge/intriqo.git"
                  href={`${GITHUB_URL}#quick-start`}
                  linkLabel="Quick Start guide"
                />
              </div>
            </Reveal>
          </div>
        </section>

        <section id="docs" className="public-section docs-section">
          <div className="container">
            <Reveal>
              <div className="section-intro">
                <p className="eyebrow">DOCUMENTATION</p>
                <h2>Self-hosting and operational reference.</h2>
                <p>Every installed Intriqo instance runs independently on your configured host, port, or reverse proxy. Initialize your administrator locally on first launch using the host setup code.</p>
              </div>
            </Reveal>

            <Reveal className="reveal-delay-1">
              <div className="docs-grid">
                <DocGuideCard
                  badge="COMPOSE INSTALL"
                  title="1. Verify, configure, and initialize"
                  summary="Targets native Linux x86-64 with Docker Engine 28+, Docker Compose 2.40+, and Python 3."
                  steps={[
                    'Verify the Compose archive and SHA256SUMS with sha256sum --check --ignore-missing SHA256SUMS.',
                    'Extract the archive, generate intriqo.env, pull pinned images, and start the stack.',
                    'Open http://127.0.0.1:8080 and enter the code from ./intriqo setup-code to create your administrator.',
                    'Set INTRIQO_INTERFACE in intriqo.env and confirm capture_ready=true in ./intriqo logs sensor.',
                  ]}
                  command={'./intriqo configure\n./intriqo pull\n./intriqo up -d --wait\n./intriqo setup-code'}
                  href={`${GITHUB_URL}/blob/main/docs/self-hosting.md`}
                  linkLabel="Read Self-host Intriqo"
                />

                <DocGuideCard
                  badge="OFFLINE & REMOTE"
                  title="2. Air-gapped & reverse proxy access"
                  summary="Operate without external internet access or expose the console behind a TLS reverse proxy."
                  steps={[
                    'For offline hosts, verify both archives, run docker image load -i, and export INTRIQO_OFFLINE=1.',
                    'For a single remote operator, keep loopback binding and forward port 8080 over SSH.',
                    'For shared networks, terminate TLS on the host, set SELF_HOSTED_ORIGIN and INTRIQO_TRUSTED_HOSTS, and strip X-Forwarded-* headers.',
                  ]}
                  command={'export INTRIQO_OFFLINE=1\n./intriqo up -d --pull never --wait\n# Remote SSH tunnel:\nssh -L 8080:127.0.0.1:8080 operator@server'}
                  href={`${GITHUB_URL}/blob/main/docs/self-hosting.md#local-and-remote-access`}
                  linkLabel="Local & remote access docs"
                />

                <DocGuideCard
                  badge="NATIVE UBUNTU"
                  title="3. Native Linux systemd runtime"
                  summary="The secondary intriqo-native package runs PostgreSQL 18, the C++ sensor, control plane, and worker under systemd."
                  steps={[
                    'Install the amd64 package on Ubuntu 26.04 with OS dependencies present.',
                    'Run sudo intriqo-native configure and retrieve the first-run code via sudo intriqo-native setup-code.',
                    'Check service health with sudo intriqo-native status, /ready, and /operational.',
                  ]}
                  command={'sudo intriqo-native configure\nsudo intriqo-native setup-code\nsudo intriqo-native status'}
                  href={`${GITHUB_URL}/blob/main/docs/native-operations.md`}
                  linkLabel="Native operations guide"
                />

                <DocGuideCard
                  badge="OPERATIONS"
                  title="4. Backups, upgrades, and recovery"
                  summary="Preserve PostgreSQL state, capture files, and private configuration in /etc/intriqo-native or intriqo.env."
                  steps={[
                    'Dump the PostgreSQL database before upgrading and store backups off-host with restricted permissions.',
                    'Reuse your existing Compose project and INTRIQO_CONFIG path when upgrading to a new release.',
                    'Consult the Compose recovery and runtime reliability guides for spool and evidence guarantees.',
                  ]}
                  command={'umask 077\n./intriqo exec -T postgres sh -c \\\n  \'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U postgres -Fc intriqo\' > intriqo-db.dump'}
                  href={DOCS_URL}
                  linkLabel="Browse all docs on GitHub"
                />
              </div>
            </Reveal>
          </div>
        </section>

        <section className="public-section final-cta-section">
          <div className="container final-cta-layout">
            <Reveal className="final-cta-content">
              <div>
                <p className="eyebrow">FOLLOW THE SIGNAL</p>
                <h2>Build your next investigation on evidence.</h2>
                <p className="final-cta-desc">
                  Explore the source, download a verified release, and deploy Intriqo on your own infrastructure.
                </p>
              </div>
              <div className="final-cta-actions">
                <ExternalLink href={GITHUB_URL} className="button button-primary">
                  Open GitHub <Icon name="arrow-up-right" size={16} />
                </ExternalLink>
                <a href="#docs" className="button button-secondary">
                  Installation Docs <Icon name="arrow-right" size={16} />
                </a>
              </div>
            </Reveal>
            <div className="final-cta-globe-wrap" aria-hidden="true">
              <SignalGlobe />
            </div>
          </div>
        </section>
      </main>

      <BeamWordmarkFooter />
    </div>
  )
}
