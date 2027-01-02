import { Link } from 'react-router-dom'
import BeamWordmarkFooter from '@/components/layout/BeamWordmarkFooter'
import { Icon } from '@/components/ui'
import { PublicNavbar } from '@/features/landing/PublicNavbar'
import '@/features/landing/landing.css'

export function NotFoundPage() {
  return (
    <div className="public-site">
      <PublicNavbar />

      <main className="public-subpage">
        <section className="public-section">
          <div className="container">
            <div className="section-intro">
              <p className="eyebrow">404 · NOT FOUND</p>
              <h1>Page not found</h1>
              <p>
                The requested page is not available on the public Intriqo website. Self-hosted console routes such as sign-in, administrator setup, and dashboards are only served by your own local installation.
              </p>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', marginTop: '28px' }}>
              <Link to="/" className="button button-primary">
                Return Home <Icon name="arrow-right" size={16} />
              </Link>
              <Link to="/docs" className="button button-secondary">
                Browse Documentation <Icon name="arrow-right" size={16} />
              </Link>
              <Link to="/download" className="button button-secondary">
                Releases &amp; Downloads <Icon name="download" size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <BeamWordmarkFooter />
    </div>
  )
}
