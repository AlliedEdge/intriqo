import { useEffect, useRef, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { GridPulse } from '@/components/GridPulse'
import { SignalGlobe } from '@/components/SignalGlobe'
import BeamWordmarkFooter from '@/components/layout/BeamWordmarkFooter'
import { Icon } from '@/components/ui'
import { LandingHero } from './LandingHero'
import { COMMUNITY_URL, GITHUB_URL } from './PublicNavbar'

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

const CAPABILITIES = [
  {
    icon: 'network' as const,
    title: 'Network visibility',
    copy: 'C++20 packet capture and flow tracking across IPv4, TCP, UDP, and ICMP on authorized host interfaces or PCAP fixtures.',
  },
  {
    icon: 'alert' as const,
    title: 'Threat detection',
    copy: 'Deterministic port-scan detection emits typed SecurityEvent records into the control plane.',
  },
  {
    icon: 'bot' as const,
    title: 'Guided investigations',
    copy: 'Structured multi-agent workflows correlate evidence and prepare investigation tasks without arbitrary execution.',
  },
  {
    icon: 'shield' as const,
    title: 'Auditable findings',
    copy: 'Explicit policy boundaries, human approval controls, and append-only audit trails keep every decision inspectable.',
  },
  {
    icon: 'activity' as const,
    title: 'Operational monitoring',
    copy: 'Built-in /live, /ready, and /operational health probes track the API, sensor capture socket, spool, and workers.',
  },
  {
    icon: 'layers' as const,
    title: 'Optional ML detection',
    copy: 'Opt-in Isolation Forest v2 scoring on flow_features.v2 produces advisory anomaly signals alongside deterministic rules.',
  },
]

export function LandingPage() {
  return (
    <div className="public-site">
      {/* 1. Existing cinematic hero */}
      <LandingHero />

      <main>
        {/* Ocean-depth transition band between underwater hero and white section */}
        <div className="ocean-depth-spacer" aria-hidden="true" />

        {/* 2. Product overview with actual console screenshot (white patterned section) */}
        <section id="product" className="public-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <Reveal>
              <div className="product-overview-layout" data-grid-avoid>
                <div className="product-overview-copy">
                  <p className="eyebrow">PRODUCT OVERVIEW</p>
                  <h2>Detection, investigation, and policy in one self-hosted console.</h2>
                  <p>
                    Intriqo pairs a C++20 network sensor with a FastAPI control plane, durable SQLite spool, and a React operator console.
                    Operators inspect events, review correlated findings, evaluate policy boundaries, and trace every action in the audit log.
                  </p>
                  <div className="product-overview-actions">
                    <Link to="/docs/quick-start" className="button button-primary">
                      Read Quick Start <Icon name="arrow-right" size={16} />
                    </Link>
                    <Link to="/docs/events-investigations" className="inline-link">
                      Explore workflow docs <Icon name="arrow-right" size={14} />
                    </Link>
                  </div>
                </div>

                <figure className="console-showcase-frame">
                  <div className="console-showcase-chrome" aria-hidden="true">
                    <span className="chrome-dot" />
                    <span className="chrome-dot" />
                    <span className="chrome-dot" />
                    <span className="chrome-title">Intriqo Console — Findings &amp; Provenance</span>
                  </div>
                  <img
                    src="/assets/console/finding-console.jpg"
                    alt="Intriqo Findings console displaying finding summary, policy boundary controls, and deterministic port-scan provenance JSON using RFC 5737 test-net addresses"
                    className="console-showcase-img"
                    loading="lazy"
                  />
                  <figcaption className="console-showcase-caption">
                    Console view showing deterministic port-scan provenance and policy evaluation with RFC 5737 test-net demonstration addresses (192.0.2.10 → 198.51.100.20).
                  </figcaption>
                </figure>
              </div>
            </Reveal>
          </div>
        </section>

        {/* 3. Core capabilities (dark section) */}
        <section id="capabilities" className="public-section">
          <div className="container">
            <Reveal>
              <div className="section-intro">
                <p className="eyebrow">CORE CAPABILITIES</p>
                <h2>Built for deterministic security operations.</h2>
                <p>
                  Every subsystem has an explicit contract, keeping packet capture, ingestion, investigation, and human authorization cleanly separated.
                </p>
              </div>
            </Reveal>
            <Reveal className="reveal-delay-1">
              <div className="capability-matrix">
                {CAPABILITIES.map((item) => (
                  <article className="capability-row" key={item.title}>
                    <span className="capability-icon">
                      <Icon name={item.icon} size={19} />
                    </span>
                    <div>
                      <h3>{item.title}</h3>
                      <p>{item.copy}</p>
                    </div>
                  </article>
                ))}
              </div>
            </Reveal>
          </div>
        </section>

        {/* 4. Self-hosted infrastructure and data privacy (white patterned section) */}
        <section id="privacy" className="public-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <Reveal>
              <div className="section-intro" data-grid-avoid>
                <p className="eyebrow">SELF-HOSTED &amp; PRIVATE</p>
                <h2>Your telemetry never leaves your infrastructure.</h2>
                <p>
                  Each installation runs independently on your own Linux server or workstation—with no external cloud dependency, no shared accounts, and no phone-home telemetry.
                </p>
              </div>
            </Reveal>
            <Reveal className="reveal-delay-1">
              <div className="privacy-pillars" data-grid-avoid>
                <article className="privacy-pillar">
                  <h3>Local-first control plane</h3>
                  <p>
                    Binds to IPv4 loopback by default with PostgreSQL over a local Unix-domain socket, HttpOnly SameSite sessions, and strict origin validation.
                  </p>
                </article>
                <article className="privacy-pillar">
                  <h3>Air-gapped operation</h3>
                  <p>
                    Verified offline image archives and local administrator initialization allow full operation in isolated or air-gapped environments.
                  </p>
                </article>
                <article className="privacy-pillar">
                  <h3>Human-gated response</h3>
                  <p>
                    Investigation agents propose findings and risk assessments, while deterministic policy boundaries and operator approvals govern every action.
                  </p>
                </article>
              </div>
            </Reveal>
          </div>
        </section>

        {/* 5. Concise installation options without terminal commands (dark section) */}
        <section id="install" className="public-section">
          <div className="container">
            <Reveal>
              <div className="section-intro">
                <p className="eyebrow">DEPLOYMENT OPTIONS</p>
                <h2>Deploy on Linux in minutes.</h2>
                <p>
                  Choose the distribution format that fits your environment. Full prerequisites, SHA-256 verification, and setup guides live in the documentation.
                </p>
              </div>
            </Reveal>
            <Reveal className="reveal-delay-1">
              <div className="install-options-grid">
                <article className="install-option-card">
                  <span className="capability-icon"><Icon name="layers" size={19} /></span>
                  <h3>Docker Compose</h3>
                  <p>
                    Digest-pinned Linux x86-64 stack with PostgreSQL, C++ sensor, control plane, spool, and investigation worker—plus optional offline and ML profiles.
                  </p>
                  <Link to="/docs/docker-compose" className="inline-link">
                    Docker Compose guide <Icon name="arrow-right" size={14} />
                  </Link>
                </article>

                <article className="install-option-card">
                  <span className="capability-icon"><Icon name="terminal" size={19} /></span>
                  <h3>Ubuntu Native Package</h3>
                  <p>
                    Systemd-managed package for Ubuntu 26.04 amd64 with PostgreSQL 18 and Python 3.14 for operators running directly on the host.
                  </p>
                  <Link to="/docs/ubuntu-native" className="inline-link">
                    Ubuntu installation guide <Icon name="arrow-right" size={14} />
                  </Link>
                </article>

                <article className="install-option-card">
                  <span className="capability-icon"><Icon name="code" size={19} /></span>
                  <h3>From Source</h3>
                  <p>
                    Build the C++20 engine, Python services, and console from the repository for local development, testing, or custom evaluation.
                  </p>
                  <Link to="/docs/quick-start" className="inline-link">
                    Quick Start &amp; source docs <Icon name="arrow-right" size={14} />
                  </Link>
                </article>
              </div>
              <div className="install-options-footer">
                <Link to="/download" className="button button-secondary">
                  <Icon name="download" size={16} /> View Releases &amp; Downloads
                </Link>
              </div>
            </Reveal>
          </div>
        </section>

        {/* 6. Open-source and community section (white patterned section) */}
        <section id="community" className="public-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <Reveal>
              <div className="community-banner" data-grid-avoid>
                <div className="community-banner-copy">
                  <p className="eyebrow">OPEN SOURCE &amp; COMMUNITY</p>
                  <h2>Transparent by design, MIT-licensed.</h2>
                  <p>
                    Intriqo is developed in the open as a modular monorepo with versioned JSON schemas, reproducible build scripts, and documented operational guarantees.
                  </p>
                </div>
                <div className="community-banner-actions">
                  <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="button button-primary">
                    <Icon name="github" size={16} /> Browse Source
                  </a>
                  <a href={COMMUNITY_URL} target="_blank" rel="noreferrer" className="button button-secondary">
                    Contributing Guide <Icon name="arrow-up-right" size={15} />
                  </a>
                  <a href={`${GITHUB_URL}/discussions`} target="_blank" rel="noreferrer" className="inline-link">
                    Join Discussions <Icon name="arrow-up-right" size={14} />
                  </a>
                </div>
              </div>
            </Reveal>
          </div>
        </section>

        {/* 7. Final CTA using existing animated globe */}
        <section className="public-section final-cta-section">
          <div className="container final-cta-layout">
            <Reveal className="final-cta-content">
              <div>
                <p className="eyebrow">FOLLOW THE SIGNAL</p>
                <h2>Build your next investigation on evidence.</h2>
                <p className="final-cta-desc">
                  Explore the documentation, download a verified release, and deploy Intriqo on your own infrastructure.
                </p>
              </div>
              <div className="final-cta-actions">
                <Link to="/docs/quick-start" className="button button-primary">
                  Get started <Icon name="arrow-right" size={16} />
                </Link>
                <Link to="/docs" className="button button-secondary">
                  Read Documentation <Icon name="arrow-right" size={16} />
                </Link>
              </div>
            </Reveal>
            <div className="final-cta-globe-wrap" aria-hidden="true">
              <SignalGlobe />
            </div>
          </div>
        </section>
      </main>

      {/* 8. Professional footer */}
      <BeamWordmarkFooter />
    </div>
  )
}
