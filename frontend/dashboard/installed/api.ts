import { request } from '@/api/client'
import type { CurrentUser, ReadinessResponse } from '@/types/api'
import { healthApi as existingHealth } from '../src/api/index'
export * from '../src/api/index'

export const healthApi = {
  ...existingHealth,
  ready: (signal?: AbortSignal) => request<ReadinessResponse & { monitoring: { status: string, components: Record<string, string> } }>('/installed/readiness', { signal }),
}

export const installedApi = {
  status: () => request<{ setup_required: boolean }>('/installed/setup', { authenticated: false }),
  setup: (body: { username: string; password: string; email: string; setup_code: string }) =>
    request<{ username: string }>('/installed/setup', { method: 'POST', body, authenticated: false }),
  login: (username: string, password: string) =>
    request<CurrentUser>('/installed/session', {
      method: 'POST', body: { username, password }, authenticated: false,
    }),
  logout: () => request<void>('/installed/session', { method: 'DELETE', authenticated: false }),
}
