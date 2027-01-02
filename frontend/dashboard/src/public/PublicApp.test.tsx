import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { PublicRoutes } from './PublicApp'

describe('Public website separation', () => {
  it('renders product, download, and documentation sections without auth or dashboard links', () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={['/']}>
        <PublicRoutes />
      </MemoryRouter>,
    )

    expect(html).toContain('Detect.')
    expect(html).toContain('id="docs"')
    expect(html).toContain('id="get-intriqo"')
    expect(html).toContain('href="#docs"')
    expect(html).toContain('https://github.com/AlliedEdge/intriqo/releases')
    expect(html).toContain('/assets/hero/intriqo-pelican-hero.mp4')
    expect(html).toContain('/assets/hero/intriqo-pelican-hero.webm')

    expect(html).not.toContain('Sign in')
    expect(html).not.toContain('Open Dashboard')
    expect(html).not.toContain('Create account')
    expect(html).not.toContain('href="/login"')
    expect(html).not.toContain('href="/signup"')
    expect(html).not.toContain('href="/setup"')
    expect(html).not.toContain('href="/dashboard"')
  })

  it('does not expose private application routes', () => {
    for (const privatePath of ['/login', '/signup', '/setup', '/dashboard', '/events', '/incidents', '/agents', '/findings']) {
      const html = renderToStaticMarkup(
        <MemoryRouter initialEntries={[privatePath]}>
          <PublicRoutes />
        </MemoryRouter>,
      )
      expect(html).not.toContain('Sign in to your Intriqo console')
      expect(html).not.toContain('Create your administrator')
    }
  })
})
