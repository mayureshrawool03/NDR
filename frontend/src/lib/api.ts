// Thin fetch wrapper. Credentials are the HttpOnly session cookie set by the backend; the CSRF token lives in memory only.
export interface QueryTrace { label: string; ms: number; rowsRead?: number; sql?: string }
export interface Reply<T> { data: T; meta: { queries: QueryTrace[]; sql_visible: boolean } }

export class ApiError extends Error {
  kind: string
  status: number
  constructor(kind: string, message: string, status: number) { super(message); this.kind = kind; this.status = status }
}

let csrf = ''
export const setCsrf = (t: string) => { csrf = t }
const listeners = new Set<(e: { type: 'unauthorized' | 'failure'; route: string; message: string }) => void>()
export const onApiEvent = (f: (e: { type: 'unauthorized' | 'failure'; route: string; message: string }) => void) => { listeners.add(f); return () => { listeners.delete(f) } }

export async function request<T>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      method, credentials: 'same-origin', signal,
      headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    throw new ApiError('network', 'The server could not be reached. Check your connection and retry.', 0)
  }
  const text = await res.text()
  let json: any = null
  try { json = text ? JSON.parse(text) : null } catch { /* non-JSON error page from a proxy */ }
  if (!res.ok) {
    const e = new ApiError(json?.error?.kind ?? 'http', json?.error?.message ?? (res.status === 502 || res.status === 504 ? 'The API gateway returned an error. The backend may be restarting.' : `Request failed (${res.status})`), res.status)
    if (res.status === 401) listeners.forEach((f) => f({ type: 'unauthorized', route: path, message: e.message }))
    else if (res.status >= 500) listeners.forEach((f) => f({ type: 'failure', route: path, message: e.message }))
    throw e
  }
  return json as T
}

export const get = <T,>(path: string, signal?: AbortSignal) => request<T>('GET', path, undefined, signal)
export const post = <T,>(path: string, body: unknown, signal?: AbortSignal) => request<T>('POST', path, body, signal)
export const put = <T,>(path: string, body: unknown) => request<T>('PUT', path, body)
export const del = <T,>(path: string) => request<T>('DELETE', path)

/** Download a CSV produced by the server. Never builds SQL in the browser. */
export async function downloadCsv(path: string, body: unknown, filename: string) {
  const res = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body) })
  if (!res.ok) { let m = `Export failed (${res.status})`; try { m = (await res.json()).error.message } catch { /* keep default */ } throw new ApiError('export', m, res.status) }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a'); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}
