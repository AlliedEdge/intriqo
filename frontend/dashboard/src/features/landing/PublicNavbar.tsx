import { useEffect, useState } from 'react'
import { Link, NavLink, useLocation } from 'react-router-dom'
import { Icon, Logo } from '@/components/ui'
import { soundEffects } from './soundEffects'

export const GITHUB_URL = 'https://github.com/AlliedEdge/intriqo'
export const RELEASES_URL = `${GITHUB_URL}/releases`
export const COMMUNITY_URL = `${GITHUB_URL}/blob/main/CONTRIBUTING.md`

export function PublicNavbar({ forceCapsule = false }: { forceCapsule?: boolean }) {
  const { pathname } = useLocation()
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [isMuted, setIsMuted] = useState(soundEffects.muted)
  const [isScrolled, setIsScrolled] = useState(() => {
    if (forceCapsule) return true
    if (typeof window !== 'undefined') {
      return window.location.search.includes('scrolled=true') || window.scrollY > 15
    }
    return false
  })

  useEffect(() => {
    setMobileMenuOpen(false)
  }, [pathname])

  useEffect(() => {
    if (forceCapsule) {
      setIsScrolled(true)
      return
    }
    const handleScroll = () => {
      if (window.location.search.includes('scrolled=true') || window.scrollY > 15) {
        setIsScrolled(true)
      } else {
        setIsScrolled(false)
      }
    }

    window.addEventListener('scroll', handleScroll, { passive: true })
    handleScroll()
    return () => window.removeEventListener('scroll', handleScroll)
  }, [forceCapsule])

  const toggleSound = () => {
    const nextMuted = soundEffects.toggleMute()
    setIsMuted(nextMuted)
  }

  const handleActionClick = () => {
    soundEffects.playClick()
  }

  const handleActionHover = () => {
    soundEffects.playHover()
  }

  return (
    <header className={`cinematic-nav-wrapper ${isScrolled ? 'is-capsule' : ''}`}>
      <div className="cinematic-nav-bar">
        <div className="nav-container container">
          <Link
            to="/"
            className="nav-brand-link"
            aria-label="Intriqo Home"
            onClick={() => {
              handleActionClick()
              window.scrollTo({ top: 0, behavior: 'smooth' })
            }}
            onMouseEnter={handleActionHover}
          >
            <Logo />
          </Link>

          <nav className="nav-links-menu" aria-label="Main Navigation">
            <a href="/#product" className="nav-link-item" onMouseEnter={handleActionHover}>
              Product
            </a>
            <NavLink
              to="/docs"
              className={({ isActive }) => `nav-link-item${isActive ? ' is-active' : ''}`}
              onClick={handleActionClick}
              onMouseEnter={handleActionHover}
            >
              Docs
            </NavLink>
            <NavLink
              to="/download"
              className={({ isActive }) => `nav-link-item${isActive ? ' is-active' : ''}`}
              onClick={handleActionClick}
              onMouseEnter={handleActionHover}
            >
              Download
            </NavLink>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="nav-link-item"
              onMouseEnter={handleActionHover}
            >
              GitHub <Icon name="github" size={14} />
            </a>
            <a
              href={COMMUNITY_URL}
              target="_blank"
              rel="noreferrer"
              className="nav-link-item"
              onMouseEnter={handleActionHover}
            >
              Community <Icon name="arrow-up-right" size={13} />
            </a>
          </nav>

          <div className="nav-actions-group">
            <button
              type="button"
              className={`sound-toggle-btn ${!isMuted ? 'is-active' : ''}`}
              onClick={toggleSound}
              title={isMuted ? 'Enable sound effects' : 'Mute sound effects'}
              aria-label={isMuted ? 'Enable UI sound effects' : 'Mute UI sound effects'}
            >
              <Icon name={isMuted ? 'sliders' : 'activity'} size={14} />
              <span>{isMuted ? 'MUTED' : 'AUDIO'}</span>
            </button>

            <Link
              to="/docs/quick-start"
              className="button button-primary button-sm"
              onClick={handleActionClick}
              onMouseEnter={handleActionHover}
            >
              Get started
            </Link>

            <button
              type="button"
              className="mobile-nav-toggle"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileMenuOpen}
              onClick={() => {
                setMobileMenuOpen((o) => !o)
                handleActionClick()
              }}
            >
              <Icon name={mobileMenuOpen ? 'x' : 'menu'} size={20} />
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="mobile-nav-drawer" role="navigation" aria-label="Mobile Navigation">
            <a href="/#product" onClick={() => setMobileMenuOpen(false)}>
              Product
            </a>
            <Link to="/docs" onClick={() => setMobileMenuOpen(false)}>
              Docs
            </Link>
            <Link to="/download" onClick={() => setMobileMenuOpen(false)}>
              Download
            </Link>
            <a href={GITHUB_URL} target="_blank" rel="noreferrer" onClick={() => setMobileMenuOpen(false)}>
              GitHub
            </a>
            <a href={COMMUNITY_URL} target="_blank" rel="noreferrer" onClick={() => setMobileMenuOpen(false)}>
              Community
            </a>
            <div style={{ display: 'flex', gap: '10px', marginTop: '8px' }}>
              <Link
                to="/docs/quick-start"
                className="button button-primary button-sm"
                style={{ flex: 1 }}
                onClick={() => setMobileMenuOpen(false)}
              >
                Get started
              </Link>
            </div>
          </div>
        )}
      </div>
    </header>
  )
}
