import { Link } from 'react-router-dom'
import BeamWordmarkFooter from '@/components/layout/BeamWordmarkFooter'
import { GridPulse } from '@/components/GridPulse'
import { Icon } from '@/components/ui'
import { GITHUB_URL, PublicNavbar, RELEASES_URL } from '@/features/landing/PublicNavbar'
import '@/features/landing/landing.css'

export function DownloadPage() {
  return (
    <div className="public-site">
      <PublicNavbar />

      <main className="public-subpage">
        <section className="public-section">
          <div className="container">
            <div className="section-intro">
              <p className="eyebrow">RELEASE DISTRIBUTION</p>
              <h1>Download Intriqo</h1>
              <p>
                Public release packages are pending until approved publication. Once published, official self-hosted release archives, <code>SHA256SUMS</code> checksums, and image inventories will be available through GitHub Releases.
              </p>
              <p style={{ marginTop: '12px' }}>
                In the meantime, you can review the release formats below or build directly from source using the Quick Start guide.
              </p>
            </div>

            <div className="download-hero-actions" style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', marginTop: '28px' }}>
              <a href={RELEASES_URL} target="_blank" rel="noreferrer" className="button button-primary">
                <Icon name="download" size={16} /> Check GitHub Releases <Icon name="arrow-up-right" size={15} />
              </a>
              <Link to="/docs/quick-start" className="button button-secondary">
                Quick Start &amp; Source Build <Icon name="arrow-right" size={16} />
              </Link>
            </div>
          </div>
        </section>

        <section className="public-section section-light-red">
          <GridPulse className="slr-grid-pulse" />
          <div className="slr-bg-canvas" aria-hidden="true">
            <div className="slr-blob slr-blob-1" /><div className="slr-blob slr-blob-2" /><div className="slr-blob slr-blob-3" />
            <div className="slr-ring slr-ring-1" /><div className="slr-ring slr-ring-2" />
            <div className="slr-sparks"><span /><span /><span /><span /><span /><span /></div>
          </div>
          <div className="container slr-content">
            <div className="section-intro" data-grid-avoid>
              <p className="eyebrow">DISTRIBUTION ARTIFACTS</p>
              <h2>Available release formats</h2>
              <p>
                Every approved release publishes a <code>SHA256SUMS</code> manifest alongside its bundles. Always verify checksums before installation.
              </p>
            </div>

            <div className="privacy-pillars" data-grid-avoid>
              <article className="privacy-pillar">
                <h3>Docker Compose Bundle</h3>
                <p>
                  Primary distribution for native Linux x86-64 hosts with Docker Engine 28+, Docker Compose 2.40+, and Python 3. Includes digest-pinned service definitions and the <code>./intriqo</code> launcher.
                </p>
                <p style={{ marginTop: '14px' }}>
                  <Link to="/docs/docker-compose" className="inline-link" style={{ color: '#b91c1c' }}>
                    Docker Compose installation <Icon name="arrow-right" size={14} />
                  </Link>
                </p>
              </article>

              <article className="privacy-pillar">
                <h3>Offline Image Archive</h3>
                <p>
                  Linux amd64 container image archive supplying the five runtime images for air-gapped hosts. Verify both the Compose and image archives against <code>SHA256SUMS</code> before loading.
                </p>
                <p style={{ marginTop: '14px' }}>
                  <Link to="/docs/offline-installation" className="inline-link" style={{ color: '#b91c1c' }}>
                    Offline installation guide <Icon name="arrow-right" size={14} />
                  </Link>
                </p>
              </article>

              <article className="privacy-pillar">
                <h3>Ubuntu Native Package</h3>
                <p>
                  Secondary <code>intriqo-native</code> amd64 <code>.deb</code> package for Ubuntu 26.04 with PostgreSQL 18, Python 3.14, and systemd service units.
                </p>
                <p style={{ marginTop: '14px' }}>
                  <Link to="/docs/ubuntu-native" className="inline-link" style={{ color: '#b91c1c' }}>
                    Native Ubuntu guide <Icon name="arrow-right" size={14} />
                  </Link>
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className="public-section">
          <div className="container">
            <div className="section-intro">
              <p className="eyebrow">INTEGRITY VERIFICATION</p>
              <h2>Verify downloads before running</h2>
              <p>
                Download the release archive and <code>SHA256SUMS</code> from the same GitHub Release, then verify checksums in your download directory before extracting or installing.
              </p>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', marginTop: '24px' }}>
              <Link to="/docs/requirements" className="inline-link">
                Check system requirements <Icon name="arrow-right" size={14} />
              </Link>
              <a href={`${GITHUB_URL}/blob/main/CHANGELOG.md`} target="_blank" rel="noreferrer" className="inline-link">
                View CHANGELOG.md <Icon name="arrow-up-right" size={14} />
              </a>
            </div>
          </div>
        </section>
      </main>

      <BeamWordmarkFooter />
    </div>
  )
}
