import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { DOC_PAGES } from '@/features/docs/docsData'
import { PublicRoutes } from './PublicApp'

describe('Public product website and documentation', () => {
  it('renders the streamlined product homepage without prototype sections or auth links', () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={['/']}>
        <PublicRoutes />
      </MemoryRouter>,
    )

    expect(html).toContain('Detect.')
    expect(html).toContain('/assets/hero/intriqo-pelican-hero.mp4')
    expect(html).toContain('/assets/hero/intriqo-pelican-hero.webm')
    expect(html).toContain('/assets/console/finding-console.jpg')
    expect(html).toContain('href="/docs"')
    expect(html).toContain('href="/docs/quick-start"')
    expect(html).toContain('href="/download"')

    // Removed prototype / auth elements
    expect(html).not.toContain('Sign in')
    expect(html).not.toContain('Open Dashboard')
    expect(html).not.toContain('Create account')
    expect(html).not.toContain('href="/login"')
    expect(html).not.toContain('href="/signup"')
    expect(html).not.toContain('href="/setup"')
    expect(html).not.toContain('href="/dashboard"')
    expect(html).not.toContain('ArchitectureExplorer')
  })

  it('renders all 15 documentation deep links with TOC and copyable code blocks', () => {
    expect(DOC_PAGES.length).toBe(15)

    for (const doc of DOC_PAGES) {
      const html = renderToStaticMarkup(
        <MemoryRouter initialEntries={[`/docs/${doc.slug}`]}>
          <PublicRoutes />
        </MemoryRouter>,
      )
      expect(html).toContain(doc.title)
      expect(html).toContain('On this page')
      expect(html).toContain('aria-label="Breadcrumb"')
    }

    const composeHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={['/docs/docker-compose']}>
        <PublicRoutes />
      </MemoryRouter>,
    )
    expect(composeHtml).toContain('tok-cmd')
    expect(composeHtml).toContain('sha256sum')
    expect(composeHtml).toContain('--check')
    expect(composeHtml).toContain('SHA256SUMS')
    expect(composeHtml).toContain('Copy command to clipboard')
  })

  it('renders the Download page with pending-publication notice', () => {
    const downloadHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={['/download']}>
        <PublicRoutes />
      </MemoryRouter>,
    )

    expect(downloadHtml).toContain('Download Intriqo')
    expect(downloadHtml).toContain('Public release packages are pending until approved publication.')
    expect(downloadHtml).toContain('https://github.com/AlliedEdge/intriqo/releases')
    expect(downloadHtml).toContain('Docker Compose Bundle')
    expect(downloadHtml).toContain('Ubuntu Native Package')
  })

  it('renders branded 404 for /login, /setup, /dashboard, /api, and unknown doc slugs', () => {
    for (const blockedPath of ['/login', '/signup', '/setup', '/dashboard', '/api', '/events', '/incidents', '/docs/unknown-slug']) {
      const html = renderToStaticMarkup(
        <MemoryRouter initialEntries={[blockedPath]}>
          <PublicRoutes />
        </MemoryRouter>,
      )
      expect(html).toContain('Page not found')
      expect(html).not.toContain('Sign in to your Intriqo console')
      expect(html).not.toContain('Create your administrator')
    }
  })
})
