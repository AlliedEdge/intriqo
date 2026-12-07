/**
 * usePolling — bounded REST polling hook.
 *
 * Extends useApi with configurable automatic refresh intervals.
 *
 * Design decisions:
 * - Only one outstanding request at a time (no overlapping requests).
 * - Polling pauses when the browser tab is hidden (Page Visibility API).
 * - Polling resumes immediately on tab focus.
 * - On network/API error: exponential backoff (doubles per failure, capped
 *   at maxBackoffMs).  Resets to intervalMs on the next success.
 * - Polling stops on 401 (session expired) — defers to auth event bus.
 * - On unmount the AbortController fires and no further state updates occur.
 * - `enabled` can be false to pause polling (e.g. for completed history).
 * - Manual `refresh()` resets the backoff and fires immediately.
 *
 * Request budget notes (per Phase 8.5):
 * - Dashboard overview: 5 s   → ~12 req/min per tab
 * - Events / workflows: 3 s   → ~20 req/min per tab
 * - Operational health: 10 s  → ~6 req/min per tab
 * These are well within the Phase 8.2 rate limit of 600 req/min per identity.
 * Multiple tabs share the same session token (sessionStorage) but are separate
 * browser contexts — each tab polls independently.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError } from '@/api/client'

export interface PollingState<T> {
  data: T | null
  loading: boolean
  error: Error | null
  updatedAt: Date | null
  refresh: () => void
  /** true while a request is in-flight (not the same as loading initial data) */
  refreshing: boolean
}

export interface PollingOptions {
  /** Polling interval in milliseconds.  Default: 5000. */
  intervalMs?: number
  /** Maximum backoff on error in milliseconds.  Default: 60000. */
  maxBackoffMs?: number
  /** Set to false to disable polling (e.g. for completed views).  Default: true. */
  enabled?: boolean
}

/** Abort a request; swallow the AbortError. */
function isCancelledError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError'
}

export function usePolling<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  key: string,
  options: PollingOptions = {},
): PollingState<T> {
  const {
    intervalMs = 5000,
    maxBackoffMs = 60000,
    enabled = true,
  } = options

  const loaderRef = useRef(loader)
  loaderRef.current = loader

  const [state, setState] = useState<Omit<PollingState<T>, 'refresh' | 'refreshing'>>({
    data: null, loading: true, error: null, updatedAt: null,
  })
  const [refreshing, setRefreshing] = useState(false)

  // Trigger counter: incrementing forces an immediate re-fetch.
  const [trigger, setTrigger] = useState(0)

  const backoffRef = useRef(intervalMs)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const inflightRef = useRef<AbortController | null>(null)
  const mountedRef = useRef(true)

  // Reset key — when the key changes treat it as a fresh page (clear stale data).
  const previousKey = useRef(key)
  const keyChanged = previousKey.current !== key
  previousKey.current = key

  const clearTimer = () => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }

  const abortInflight = () => {
    if (inflightRef.current) {
      inflightRef.current.abort()
      inflightRef.current = null
    }
  }

  const scheduleNext = useCallback((delayMs: number) => {
    clearTimer()
    timerRef.current = setTimeout(() => setTrigger((t) => t + 1), delayMs)
  }, [])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      clearTimer()
      abortInflight()
    }
  }, [])

  useEffect(() => {
    if (!enabled) {
      clearTimer()
      abortInflight()
      if (keyChanged) setState((s) => ({ ...s, data: null, loading: true, error: null }))
      return
    }

    // Abort any previous in-flight request.
    abortInflight()
    const controller = new AbortController()
    inflightRef.current = controller

    if (keyChanged) {
      backoffRef.current = intervalMs
      setState({ data: null, loading: true, error: null, updatedAt: null })
    } else {
      setRefreshing(true)
    }

    // Don't poll if tab is hidden — schedule a check for when it becomes visible.
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
      clearTimer()
      const onVisible = () => {
        document.removeEventListener('visibilitychange', onVisible)
        if (mountedRef.current) setTrigger((t) => t + 1)
      }
      document.addEventListener('visibilitychange', onVisible)
      setRefreshing(false)
      return () => document.removeEventListener('visibilitychange', onVisible)
    }

    loaderRef.current(controller.signal).then(
      (data) => {
        if (!mountedRef.current || controller.signal.aborted) return
        backoffRef.current = intervalMs  // reset backoff on success
        setState({ data, loading: false, error: null, updatedAt: new Date() })
        setRefreshing(false)
        scheduleNext(intervalMs)
      },
      (err: unknown) => {
        if (!mountedRef.current || isCancelledError(err)) return
        // Don't retry on auth errors — session is gone.
        const isAuth = err instanceof ApiError && (err.status === 401 || err.status === 403)
        const error = err instanceof Error ? err : new Error('Request failed')
        setState((s) => ({ ...s, loading: false, error, updatedAt: s.updatedAt }))
        setRefreshing(false)
        if (!isAuth) {
          // Exponential backoff, capped.
          backoffRef.current = Math.min(backoffRef.current * 2, maxBackoffMs)
          scheduleNext(backoffRef.current)
        }
      },
    )

    // Tab visibility: resume immediately when the tab becomes active.
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible' && mountedRef.current) {
        clearTimer()
        setTrigger((t) => t + 1)
      }
    }
    document.addEventListener('visibilitychange', onVisibilityChange)

    return () => {
      controller.abort()
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
    // key + trigger drive re-fetches; enabled and intervalMs need to restart polling.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, trigger, enabled, intervalMs, maxBackoffMs, scheduleNext])

  const refresh = useCallback(() => {
    backoffRef.current = intervalMs
    clearTimer()
    setTrigger((t) => t + 1)
  }, [intervalMs])

  return { ...state, refresh, refreshing }
}
