import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { isAxiosError } from 'axios'

const TONES = {
  critical: 'bg-red-500/15 text-red-300 ring-red-500/40',
  high: 'bg-orange-500/15 text-orange-300 ring-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
  low: 'bg-sky-500/15 text-sky-300 ring-sky-500/40',
  good: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40',
  info: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/40',
  muted: 'bg-slate-600/20 text-slate-300 ring-slate-500/40',
} as const
export type Tone = keyof typeof TONES

const STATUS_TONE: Record<string, Tone> = {
  new: 'info', open: 'info', acknowledged: 'medium', investigating: 'info', in_progress: 'info',
  contained: 'good', resolved: 'good', closed: 'muted', false_positive: 'muted',
  pending_approval: 'medium', approved: 'good', rejected: 'critical', executed: 'good',
  running: 'good', completed: 'muted', stopped: 'muted', failed: 'critical',
  malicious: 'critical', suspicious: 'medium', unknown: 'muted',
  success: 'good', failure: 'critical', blocked: 'high', denied: 'high',
}

export function Badge({ children, tone = 'muted' }: { children: ReactNode; tone?: Tone }) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${TONES[tone]}`}>
      {children}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  const tone: Tone = severity in TONES ? (severity as Tone) : 'muted'
  return <Badge tone={tone}>{severity}</Badge>
}

export function StatusBadge({ status }: { status: string }) {
  return <Badge tone={STATUS_TONE[status] ?? 'muted'}>{status.replace(/_/g, ' ')}</Badge>
}

export function Card({
  title, action, children, className = '',
}: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border border-slate-800 bg-slate-900 ${className}`}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
          <h2 className="text-sm font-medium uppercase tracking-wide text-slate-400">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions}
    </div>
  )
}

export function StatCard({ label, value, hint, accent = 'text-slate-100' }: {
  label: string; value: ReactNode; hint?: string; accent?: string
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`mt-1 text-3xl font-semibold ${accent}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  )
}

type Variant = 'default' | 'primary' | 'danger'
export function Button({
  variant = 'default', className = '', ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  const styles: Record<Variant, string> = {
    default: 'border border-slate-700 hover:bg-slate-800',
    primary: 'bg-emerald-600 text-white hover:bg-emerald-500',
    danger: 'bg-red-600/80 text-white hover:bg-red-500',
  }
  return (
    <button
      type="button"
      {...props}
      className={`rounded px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${styles[variant]} ${className}`}
    />
  )
}

export const inputClass =
  'w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none'

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block space-y-1 text-sm">
      <span className="text-slate-400">{label}</span>
      {children}
    </label>
  )
}

export function errorMessage(error: unknown): string {
  if (isAxiosError(error)) {
    const detail = error.response?.data?.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg)
    if (error.response) return `Request failed (${error.response.status})`
    return 'Cannot reach the server.'
  }
  return error instanceof Error ? error.message : 'Something went wrong.'
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="my-2 rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-300">
      {errorMessage(error)}
    </p>
  )
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return <div className="py-6 text-center text-sm text-slate-500">{label}</div>
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-6 text-center text-sm text-slate-500">{children}</div>
}

export function JsonBlock({ value }: { value: unknown }) {
  return (
    <pre className="max-h-64 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  )
}

export function Pager({ total, offset, limit, onOffset }: {
  total: number; offset: number; limit: number; onOffset: (offset: number) => void
}) {
  const from = total === 0 ? 0 : offset + 1
  const to = Math.min(offset + limit, total)
  return (
    <div className="mt-3 flex items-center justify-between text-sm text-slate-400">
      <span>{from}–{to} of {total}</span>
      {total > limit && (
        <div className="flex gap-2">
          <Button disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - limit))}>Previous</Button>
          <Button disabled={offset + limit >= total} onClick={() => onOffset(offset + limit)}>Next</Button>
        </div>
      )}
    </div>
  )
}

export function formatTime(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : '—'
}

export function timeAgo(value?: string | null): string {
  if (!value) return '—'
  const seconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  return `${Math.floor(seconds / 86400)}d ago`
}