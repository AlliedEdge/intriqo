import { useState, type ReactNode } from 'react'
import { Icon } from '@/components/ui'

function highlightLine(line: string, lang: string): ReactNode {
  if (lang === 'bash' || lang === 'dotenv') {
    const trimmed = line.trimStart()
    if (trimmed.startsWith('#')) {
      return <span className="tok-comment">{line}</span>
    }
    if (lang === 'dotenv' && line.includes('=')) {
      const idx = line.indexOf('=')
      return (
        <>
          <span className="tok-key">{line.slice(0, idx)}</span>
          <span className="tok-op">=</span>
          <span className="tok-val">{line.slice(idx + 1)}</span>
        </>
      )
    }
    const parts = line.split(/(\s+)/)
    let firstToken = true
    return parts.map((part, i) => {
      if (/^\s+$/.test(part)) return part
      if (firstToken) {
        firstToken = false
        return <span key={i} className="tok-cmd">{part}</span>
      }
      if (part.startsWith('--') || (part.startsWith('-') && part.length > 1)) {
        return <span key={i} className="tok-flag">{part}</span>
      }
      if (part.startsWith('$') || part.includes('=') || part.startsWith('"') || part.startsWith("'")) {
        return <span key={i} className="tok-val">{part}</span>
      }
      return <span key={i}>{part}</span>
    })
  }
  return line
}

export function CodeBlock({
  code,
  language = 'bash',
  title,
}: {
  code: string
  language?: 'bash' | 'dotenv' | 'text'
  title?: string
}) {
  const [copied, setCopied] = useState(false)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }

  const lines = code.split('\n')

  return (
    <div className="docs-codeblock">
      <div className="docs-codeblock-head">
        <span className="docs-codeblock-lang">{title || language}</span>
        <button
          type="button"
          className="docs-copy-btn"
          onClick={copy}
          aria-label={copied ? 'Copied command' : 'Copy command to clipboard'}
        >
          <Icon name={copied ? 'check' : 'list'} size={13} />
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre>
        <code>
          {lines.map((line, idx) => (
            <span className="docs-code-line" key={idx}>
              {highlightLine(line, language)}
              {idx < lines.length - 1 ? '\n' : ''}
            </span>
          ))}
        </code>
      </pre>
    </div>
  )
}
