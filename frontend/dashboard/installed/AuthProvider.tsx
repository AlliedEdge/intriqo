import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { ApiError, clearAccessToken, onUnauthorized } from '@/api/client'
import type { CurrentUser } from '@/types/api'
import { authApi, installedApi } from './api'

type Status = 'loading' | 'setup' | 'anonymous' | 'authenticated' | 'unavailable'

interface Session {
  status: Status
  user: CurrentUser | null
  refresh: () => void
  signIn: (username: string, password: string) => Promise<CurrentUser>
  signOut: () => Promise<void>
}

const AuthContext = createContext<Session | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<CurrentUser | null>(null)
  const [status, setStatus] = useState<Status>('loading')
  const [attempt, setAttempt] = useState(0)
  const refresh = useCallback(() => setAttempt((value) => value + 1), [])

  useEffect(() => {
    let active = true
    clearAccessToken()
    setStatus('loading')
    async function restore() {
      try {
        const info = await installedApi.status()
        if (info.setup_required) {
          if (active) setStatus('setup')
          return
        }
        const current = await authApi.me()
        if (active) {
          setUser(current)
          setStatus('authenticated')
        }
      } catch (error) {
        if (active) setStatus(error instanceof ApiError && error.status === 401 ? 'anonymous' : 'unavailable')
      }
    }
    void restore()
    return () => { active = false }
  }, [attempt])

  useEffect(() => onUnauthorized(() => {
    setUser(null)
    setStatus((value) => value === 'authenticated' ? 'anonymous' : value)
  }), [])

  const signIn = async (username: string, password: string) => {
    const current = await installedApi.login(username, password)
    setUser(current)
    setStatus('authenticated')
    return current
  }

  const signOut = async () => {
    await installedApi.logout()
    setUser(null)
    setStatus('anonymous')
  }

  return <AuthContext.Provider value={{ user, status, refresh, signIn, signOut }}>
    {children}
  </AuthContext.Provider>
}

export function useAuth() {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('No installed session provider')
  return auth
}
