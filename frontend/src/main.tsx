import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import './styles/ds.css'
import { App } from './app/App'
import { AuthProvider } from './lib/auth'
import { markRefreshed } from './lib/scope'

const queryClient = new QueryClient({ defaultOptions: { queries: { refetchOnWindowFocus: false } } })
// "last successful data refresh" = the most recent time any panel received fresh data
queryClient.getQueryCache().subscribe((e: Parameters<Parameters<QueryCache['subscribe']>[0]>[0]) => { if (e.type === 'updated' && e.action.type === 'success') markRefreshed() })

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider><App /></AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
)
