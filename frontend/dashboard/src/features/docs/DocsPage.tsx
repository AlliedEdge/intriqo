import { useEffect, useMemo, useState } from 'react'
import { Link, NavLink, useParams } from 'react-router-dom'
import BeamWordmarkFooter from '@/components/layout/BeamWordmarkFooter'
import { Icon } from '@/components/ui'
import { PublicNavbar } from '@/features/landing/PublicNavbar'
import { NotFoundPage } from '@/features/public/NotFoundPage'
import '@/features/landing/landing.css'
import { CodeBlock } from './CodeBlock'
import { DOC_CATEGORIES, DOC_PAGES, type DocPageData } from './docsData'
import './docs.css'

function matchesQuery(page: DocPageData, query: string): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true
  if (page.title.toLowerCase().includes(q) || page.description.toLowerCase().includes(q)) return true
  return page.sections.some(
    (s) =>
      s.heading.toLowerCase().includes(q) ||
      s.paragraphs?.some((p) => p.toLowerCase().includes(q)) ||
      s.bullets?.some((b) => b.toLowerCase().includes(q)) ||
      s.ordered?.some((o) => o.toLowerCase().includes(q)) ||
      s.codeBlocks?.some((c) => c.code.toLowerCase().includes(q)),
  )
}

export function DocsPage() {
  const { slug } = useParams<{ slug?: string }>()
  const matchedPage = slug ? DOC_PAGES.find((item) => item.slug === slug) : DOC_PAGES[0]
  const page = matchedPage ?? DOC_PAGES[0]
  const [query, setQuery] = useState('')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false)

  useEffect(() => {
    setMobileSidebarOpen(false)
    window.scrollTo({ top: 0, behavior: 'auto' })
  }, [page.slug])

  const filteredPages = useMemo(
    () => (query.trim() ? DOC_PAGES.filter((p) => matchesQuery(p, query)) : DOC_PAGES),
    [query],
  )

  if (slug && !matchedPage) {
    return <NotFoundPage />
  }

  const currentIndex = DOC_PAGES.findIndex((p) => p.slug === page.slug)
  const prevPage = currentIndex > 0 ? DOC_PAGES[currentIndex - 1] : null
  const nextPage = currentIndex >= 0 && currentIndex < DOC_PAGES.length - 1 ? DOC_PAGES[currentIndex + 1] : null

  return (
    <div className="public-site">
      <PublicNavbar />

      <div className="docs-shell">
        <div className="docs-toolbar">
          <button
            type="button"
            className="button button-secondary button-sm"
            onClick={() => setMobileSidebarOpen((open) => !open)}
            aria-expanded={mobileSidebarOpen}
          >
            <Icon name={mobileSidebarOpen ? 'x' : 'menu'} size={15} />
            <span>{mobileSidebarOpen ? 'Close menu' : 'Documentation menu'}</span>
          </button>
          <span className="docs-source-meta">{page.category}</span>
        </div>

        <div className={`container docs-layout${sidebarCollapsed ? ' is-sidebar-collapsed' : ''}`}>
          <aside
            className={`docs-sidebar${mobileSidebarOpen ? ' is-mobile-open' : ''}`}
            aria-label="Documentation navigation"
          >
            <div className="docs-sidebar-header">
              {!sidebarCollapsed && <span className="docs-sidebar-title">Documentation</span>}
              <button
                type="button"
                className="docs-collapse-btn"
                onClick={() => setSidebarCollapsed((c) => !c)}
                aria-label={sidebarCollapsed ? 'Expand documentation sidebar' : 'Collapse documentation sidebar'}
                title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              >
                <Icon name={sidebarCollapsed ? 'chevron-right' : 'chevron-left'} size={15} />
              </button>
            </div>

            {!sidebarCollapsed && (
              <>
                <div className="docs-search-wrap">
                  <input
                    type="search"
                    className="docs-search-input"
                    placeholder="Search documentation…"
                    aria-label="Search documentation"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                  {query && (
                    <button
                      type="button"
                      className="docs-search-clear"
                      onClick={() => setQuery('')}
                      aria-label="Clear search"
                    >
                      <Icon name="x" size={13} />
                    </button>
                  )}
                </div>

                {DOC_CATEGORIES.map((category) => {
                  const items = filteredPages.filter((p) => p.category === category)
                  if (items.length === 0) return null
                  return (
                    <div className="docs-nav-group" key={category}>
                      <p className="docs-nav-group-title">{category}</p>
                      <ul className="docs-nav-list">
                        {items.map((item) => (
                          <li key={item.slug}>
                            <NavLink
                              to={`/docs/${item.slug}`}
                              className={({ isActive }) =>
                                `docs-nav-link${isActive || (!slug && item.slug === 'quick-start') ? ' is-active' : ''}`
                              }
                            >
                              {item.title}
                            </NavLink>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )
                })}
              </>
            )}
          </aside>

          <main className="docs-main">
            <nav className="docs-breadcrumbs" aria-label="Breadcrumb">
              <Link to="/docs">Docs</Link>
              <span aria-hidden="true">/</span>
              <span>{page.category}</span>
              <span aria-hidden="true">/</span>
              <span>{page.title}</span>
            </nav>

            {query.trim() && (
              <section className="docs-search-results" aria-label="Search results">
                <h2>
                  Search results for “{query.trim()}” ({filteredPages.length})
                </h2>
                {filteredPages.length === 0 ? (
                  <p className="docs-source-meta">No matching documentation pages found.</p>
                ) : (
                  filteredPages.map((hit) => (
                    <Link
                      key={hit.slug}
                      to={`/docs/${hit.slug}`}
                      className="docs-search-hit"
                      onClick={() => setQuery('')}
                    >
                      <strong>{hit.title}</strong>
                      <span>{hit.description}</span>
                    </Link>
                  ))
                )}
              </section>
            )}

            <article>
              <header className="docs-article-header">
                <h1>{page.title}</h1>
                <p className="docs-article-desc">{page.description}</p>
                <div className="docs-source-meta">Verified source: {page.sourcePath}</div>
              </header>

              {page.sections.map((section) => (
                <section className="docs-section-block" id={section.id} key={section.id}>
                  <h2>{section.heading}</h2>

                  {section.paragraphs?.map((text, idx) => (
                    <p key={idx}>{text}</p>
                  ))}

                  {section.bullets && (
                    <ul>
                      {section.bullets.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  )}

                  {section.ordered && (
                    <ol>
                      {section.ordered.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ol>
                  )}

                  {section.table && (
                    <div className="docs-table-wrap">
                      <table className="docs-table">
                        <thead>
                          <tr>
                            {section.table.headers.map((header) => (
                              <th key={header} scope="col">{header}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {section.table.rows.map((row, rowIdx) => (
                            <tr key={rowIdx}>
                              {row.map((cell, cellIdx) => (
                                <td key={cellIdx}>
                                  {cellIdx === 0 ? <code>{cell}</code> : cell}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {section.codeBlocks?.map((block, idx) => (
                    <CodeBlock
                      key={idx}
                      code={block.code}
                      language={block.language}
                      title={block.title}
                    />
                  ))}

                  {section.note && <div className="docs-note">{section.note}</div>}
                </section>
              ))}
            </article>

            <nav className="docs-pager" aria-label="Documentation pagination">
              <div>
                {prevPage && (
                  <Link to={`/docs/${prevPage.slug}`} className="docs-pager-link">
                    <span className="docs-pager-label">Previous</span>
                    <span className="docs-pager-title">← {prevPage.title}</span>
                  </Link>
                )}
              </div>
              <div>
                {nextPage && (
                  <Link to={`/docs/${nextPage.slug}`} className="docs-pager-link is-next">
                    <span className="docs-pager-label">Next</span>
                    <span className="docs-pager-title">{nextPage.title} →</span>
                  </Link>
                )}
              </div>
            </nav>
          </main>

          <aside className="docs-toc" aria-label="Table of contents">
            <p className="docs-toc-title">On this page</p>
            <ul>
              {page.sections.map((section) => (
                <li key={section.id}>
                  <a href={`#${section.id}`}>{section.heading}</a>
                </li>
              ))}
            </ul>
          </aside>
        </div>
      </div>

      <BeamWordmarkFooter />
    </div>
  )
}
