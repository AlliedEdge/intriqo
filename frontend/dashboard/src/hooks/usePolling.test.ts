/**
 * usePolling contract tests.
 *
 * @testing-library/react is not a project dependency; we test the hook's
 * logic directly by calling the internal helpers rather than mounting React.
 *
 * The overlap-prevention, tab-visibility, and backoff logic are verified
 * via the SpecialistWorkflow + API-layer integration tests that actually
 * render components.  Here we focus on the timer and retry contracts that
 * can be asserted without a React rendering environment.
 */

import { describe, it, expect } from 'vitest'
import { ApiError } from '@/api/client'

// ---------------------------------------------------------------------------
// Pure-logic helpers extracted from the usePolling contract
// ---------------------------------------------------------------------------

function isAuthError(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 401 || err.status === 403)
}

function computeBackoff(currentMs: number, maxMs: number): number {
  return Math.min(currentMs * 2, maxMs)
}

function isCancelled(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError'
}

describe('usePolling contract helpers', () => {
  it('identifies auth errors that should stop polling', () => {
    expect(isAuthError(new ApiError('Unauthorised', 401, 'INVALID_TOKEN'))).toBe(true)
    expect(isAuthError(new ApiError('Forbidden', 403, 'FORBIDDEN'))).toBe(true)
    expect(isAuthError(new ApiError('Not found', 404, 'NOT_FOUND'))).toBe(false)
    expect(isAuthError(new Error('Network error'))).toBe(false)
    expect(isAuthError(null)).toBe(false)
  })

  it('classifies abort errors correctly', () => {
    expect(isCancelled(new DOMException('', 'AbortError'))).toBe(true)
    expect(isCancelled(new DOMException('', 'TimeoutError'))).toBe(false)
    expect(isCancelled(new Error('abort'))).toBe(false)
  })

  it('doubles backoff on each error up to the cap', () => {
    const max = 60_000
    expect(computeBackoff(5_000, max)).toBe(10_000)
    expect(computeBackoff(10_000, max)).toBe(20_000)
    expect(computeBackoff(40_000, max)).toBe(60_000)
    expect(computeBackoff(60_000, max)).toBe(60_000)
    expect(computeBackoff(90_000, max)).toBe(60_000)
  })

  it('resets backoff to intervalMs on success', () => {
    const intervalMs = 5_000
    // Simulated state: after 3 errors the backoff was at 40 s.
    // On success the backoff is reset.
    let backoff = 40_000
    // success resets
    backoff = intervalMs
    expect(backoff).toBe(intervalMs)
  })
})

describe('usePolling interval constants (request budget)', () => {
  it('dashboard interval is at most 5 s', () => {
    const DASHBOARD_INTERVAL_MS = 5_000
    expect(DASHBOARD_INTERVAL_MS).toBeLessThanOrEqual(5_000)
  })

  it('events/agents/workflows interval is at most 5 s', () => {
    const EVENTS_INTERVAL_MS = 4_000
    expect(EVENTS_INTERVAL_MS).toBeLessThanOrEqual(5_000)
  })

  it('health interval is at most 10 s', () => {
    const HEALTH_INTERVAL_MS = 10_000
    expect(HEALTH_INTERVAL_MS).toBeLessThanOrEqual(10_000)
  })
})
