import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { ApiError, post, get, type Reply } from './api'
import { useScope, type Scope } from './scope'

interface Opts { exact?: boolean; enabled?: boolean; refetchMs?: number | false; stale?: number; scopeOverride?: Partial<Scope> }

/** POST an endpoint with the page's current scope. Keeps the previous result on screen while a new one loads. */
export function useScoped<T>(path: string, extra: Record<string, unknown> = {}, opts: Opts = {}) {
  const { scope } = useScope({ exact: opts.exact })
  const body = { ...extra, scope: { ...scope, ...opts.scopeOverride, filters: { ...scope.filters, ...opts.scopeOverride?.filters } } }
  return useApi<T>(path, body, opts)
}

export function useApi<T>(path: string, body: Record<string, unknown>, opts: Opts = {}) {
  return useQuery<Reply<T>, ApiError>({
    queryKey: ['v4', path, body],
    queryFn: ({ signal }) => post<Reply<T>>(path, body, signal),
    placeholderData: keepPreviousData,
    staleTime: opts.stale ?? 10_000,
    refetchInterval: opts.refetchMs || false,
    enabled: opts.enabled ?? true,
    retry: (n, e) => n < 1 && (e.status === 0 || e.status >= 502),
  })
}

export function useGet<T>(path: string, opts: Opts = {}) {
  return useQuery<Reply<T>, ApiError>({ queryKey: ['v4get', path], queryFn: ({ signal }) => get<Reply<T>>(path, signal), staleTime: opts.stale ?? 60_000, refetchInterval: opts.refetchMs || false, enabled: opts.enabled ?? true, retry: false })
}
