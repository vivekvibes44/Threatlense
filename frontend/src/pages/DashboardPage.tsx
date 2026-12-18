import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'

import { ApiStatus } from '../components/common/ApiStatus'
import { Card, Empty, ErrorBox, Loading, PageHeader, SeverityBadge, StatCard, timeAgo } from '../components/ui'
import { dashboardApi } from '../services/threatlens'
import { useLiveStore } from '../store/live'

const TICK = { fill: '#94a3b8', fontSize: 11 }
const TOOLTIP = { backgroundColor: '#0f172a', border: '1px solid #334155', borderRadius: 6, fontSize: 12 }
const SEVERITIES = ['critical', 'high', 'medium', 'low']
const SEVERITY_BAR: Record<string, string> = {
  critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-amber-500', low: 'bg-sky-500',
}

function Bars({ values, colors }: { values: Record<string, number>; colors?: Record<string, string> }) {
  const entries = Object.entries(values)
  const max = Math.max(1, ...entries.map(([, value]) => value))
  if (entries.length === 0) return <Empty>No data yet.</Empty>
  return (
    <div className="space-y-2">
      {entries.map(([name, value]) => (
        <div key={name}>
          <div className="mb-0.5 flex justify-between text-xs text-slate-400">
            <span>{name.replace(/_/g, ' ')}</span>
            <span>{value}</span>
          </div>
          <div className="h-2 rounded bg-slate-800">
            <div
              className={`h-2 rounded ${colors?.[name] ?? 'bg-emerald-500'}`}
              style={{ width: `${(value / max) * 100}%` }}
            />
          </div>
        </div>
      ))}
    </div>
  )
}

export function DashboardPage() {
  const summary = useQuery({ queryKey: ['dashboard', 'summary'], queryFn: dashboardApi.summary, refetchInterval: 15_000 })
  const timeline = useQuery({ queryKey: ['dashboard', 'timeline'], queryFn: () => dashboardApi.timeline(60, 5), refetchInterval: 15_000 })
  const trends = useQuery({ queryKey: ['dashboard', 'trends'], queryFn: () => dashboardApi.trends(14), refetchInterval: 60_000 })
  const activity = useQuery({ queryKey: ['dashboard', 'activity'], queryFn: () => dashboardApi.activity(10), refetchInterval: 15_000 })
  const live = useLiveStore((state) => state.recent)

  const s = summary.data
  const timelineData = (timeline.data ?? []).map((bucket) => ({
    label: new Date(bucket.start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    events: bucket.count,
  }))
  const trendData = (trends.data ?? []).map((point) => ({ ...point, label: point.date.slice(5) }))
  const severityValues = Object.fromEntries(
    SEVERITIES.map((key) => [key, s?.open_alerts_by_severity?.[key] ?? 0]),
  )

  return (
    <section>
      <PageHeader title="Dashboard" subtitle="Live overview of events, alerts and incidents." />
      <ErrorBox error={summary.error} />
      {summary.isPending && <Loading />}

      {s && s.total_events === 0 && (
        <div className="mb-5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          No events yet. Open the <Link to="/simulator" className="font-medium underline">Simulator</Link> and run
          an attack scenario to see the platform react.
        </div>
      )}

      {s && (
        <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatCard label="Events stored" value={s.total_events} />
          <StatCard label="Open alerts" value={s.open_alerts} hint={`${s.total_alerts} in total`} />
          <StatCard label="Critical + high" value={s.critical_alerts + s.high_alerts} accent="text-red-300" />
          <StatCard label="Open incidents" value={s.open_incidents} accent="text-orange-300" />
          <StatCard label="Pending responses" value={s.pending_response_actions} hint="awaiting approval" />
          <StatCard label="Threat-intel matches" value={s.threat_intel_matches} />
          <StatCard label="ML anomalies" value={s.ml_anomalies} />
          <StatCard label="Active simulations" value={s.active_simulations} accent="text-emerald-300" />
        </div>
      )}

      <div className="mb-5 grid gap-4 lg:grid-cols-2">
        <Card title="Events, last hour">
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timelineData}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="label" tick={TICK} />
                <YAxis allowDecimals={false} tick={TICK} width={36} />
                <Tooltip contentStyle={TOOLTIP} />
                <Area type="monotone" dataKey="events" stroke="#34d399" fill="#34d39933" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Alerts and incidents, 14 days">
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trendData}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="label" tick={TICK} />
                <YAxis allowDecimals={false} tick={TICK} width={30} />
                <Tooltip contentStyle={TOOLTIP} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="alerts" fill="#f59e0b" />
                <Bar dataKey="incidents" fill="#ef4444" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Open alerts by severity">
          <Bars values={severityValues} colors={SEVERITY_BAR} />
        </Card>
        <Card title="Events by category">
          <Bars values={s?.events_by_category ?? {}} />
        </Card>
        <Card title="System">
          <ApiStatus />
        </Card>
        <Card title="Recent activity" className="lg:col-span-2">
          {activity.data && activity.data.length === 0 && <Empty>Nothing yet.</Empty>}
          <ul className="divide-y divide-slate-800">
            {(activity.data ?? []).map((item) => (
              <li key={`${item.kind}-${item.id}`} className="flex items-center gap-3 py-2 text-sm">
                <SeverityBadge severity={item.severity} />
                <Link
                  to={item.kind === 'incident' ? `/incidents/${item.id}` : `/alerts/${item.id}`}
                  className="min-w-0 flex-1 truncate hover:text-emerald-300"
                >
                  <span className="mr-2 text-xs uppercase text-slate-500">{item.kind}</span>
                  {item.title}
                </Link>
                <span className="shrink-0 text-xs text-slate-500">{timeAgo(item.timestamp)}</span>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Live feed">
          {live.length === 0 && <Empty>Waiting for activity…</Empty>}
          <ul className="space-y-1.5 text-xs">
            {live.slice(0, 8).map((message, index) => (
              <li key={`${message.sent_at}-${index}`} className="flex justify-between gap-2 text-slate-300">
                <span className="truncate">
                  <span className="text-emerald-400">{message.type}</span>{' '}
                  {String(message.data?.title ?? message.data?.id ?? '')}
                </span>
                <span className="shrink-0 text-slate-500">{timeAgo(message.sent_at)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </section>
  )
}