import { Link } from 'react-router-dom'
import { Icon } from '@/components/ui'
import { HeroVideo } from './HeroVideo'
import { GITHUB_URL, PublicNavbar } from './PublicNavbar'
import { soundEffects } from './soundEffects'
import './landing.css'

export function LandingHero() {
  const handleActionClick = () => {
    soundEffects.playClick()
  }

  const handleActionHover = () => {
    soundEffects.playHover()
  }

  return (
    <div className="cinematic-hero-section">
      {/* 1. Full-bleed Hero Background Video & Poster */}
      <HeroVideo />

      {/* 2. Dynamic Sticky Navbar: Full-width square at top, morphs into floating capsule on scroll */}
      <PublicNavbar />

      {/* 3. Hero Content Area: Clean, dominant copy on left, cinematic pelican lake view across center and right */}
      <div className="hero-content-area">
        <div className="hero-copy-block">
          <h1 className="hero-headline">
            <span>Detect.</span>
            <span>Investigate.</span>
            <span className="hero-headline-accent">Understand.</span>
          </h1>

          <p className="hero-description-text">
            An open-source security operations platform for detecting, investigating, and understanding network threats in real time.
          </p>

          <div className="hero-cta-group">
            <Link
              to="/docs/quick-start"
              className="hero-btn-primary"
              onClick={handleActionClick}
              onMouseEnter={handleActionHover}
            >
              Get started <Icon name="arrow-right" size={17} />
            </Link>

            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="hero-btn-secondary"
              onClick={handleActionClick}
              onMouseEnter={handleActionHover}
            >
              <Icon name="github" size={17} />
              View on GitHub
            </a>
          </div>
        </div>
      </div>

      {/* 4. Organic Lake Wave Transition precisely at the bottom edge */}
      <div className="hero-bottom-transition" aria-hidden="true">
        <svg
          className="hero-transition-wave"
          viewBox="0 0 1440 80"
          preserveAspectRatio="none"
          fill="none"
        >
          <path
            d="M0,32 C360,78 720,12 1080,54 C1260,72 1380,38 1440,46 L1440,80 L0,80 Z"
            fill="var(--bg)"
          />
        </svg>
      </div>
    </div>
  )
}
