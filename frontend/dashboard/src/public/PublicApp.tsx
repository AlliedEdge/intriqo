import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { DocsPage } from '@/features/docs/DocsPage'
import { LandingPage } from '@/features/landing/LandingPage'
import { DownloadPage } from '@/features/public/DownloadPage'
import { NotFoundPage } from '@/features/public/NotFoundPage'

export function PublicRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/docs" element={<DocsPage />} />
      <Route path="/docs/:slug" element={<DocsPage />} />
      <Route path="/download" element={<DownloadPage />} />
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  )
}

export default function PublicApp() {
  return (
    <BrowserRouter>
      <PublicRoutes />
    </BrowserRouter>
  )
}
