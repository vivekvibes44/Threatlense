import { Link } from 'react-router'

export function NotFoundPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-200">
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <Link to="/" className="text-emerald-400 hover:underline">
        Back to the dashboard
      </Link>
    </div>
  )
}