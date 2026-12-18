import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'

import { AssistantPanel } from '../components/AssistantPanel'
import {
  Badge, Button, Card, Empty, ErrorBox, JsonBlock, Loading, PageHeader, SeverityBadge, StatusBadge, formatTime,
} from '../components/ui'
import { alertsApi } from '../services/threatlens'
import type { AlertDetail, Dict } from '../types/api'

const STATUS_ACTIONS: [string, string][] = [
  ['acknowledged', 'Acknowledge'], ['investigating', 'Investigate'],
  ['resolved', 'Resolve'], ['false_positive', 'False positive'],
]

function Enrichment({ data }: { data: Dict | null }) {
  if (!data) return <Empty>Not enriched yet.</Empty>
  const entries = Object.entries<Dict>(data.indicators ?? {})
  if (entries.length === 0) return <Empty>No external addresses to look up.</Empty>
  return (
    <div className="space-y-3">
      {entries.map(([address, info]) => (
        <div key={address} className="rounded border border-slate-800 p-3 text-sm">
          <div className="mb-1 flex items-center gap-2">
            <code>{address}</code>
            <StatusBadge status={info.verdict} />
          </div>
          {(info.results ?? []).map((result: Dict) => (
            <p key={result.provider} className="text-slate-300">
              <span className="text-slate-500">{result.provider}:</span> {result.summary}
            </p>
          ))}
          {(info.errors ?? []).map((error: Dict) => (
            <p key={error.provider} className="text-xs text-amber-300">{error.provider}: {error.message}</p>
          ))}
          {info.external_skipped_reason && <p className="text-xs text-slate-500">{info.external_skipped_reason}</p>}
        </div>
      ))}
    </div>
  )
}

export function AlertDetailPage() {
  const id = Number(useParams().alertId)
  const queryClient = useQueryClient()
  const key = ['alerts', 'detail', id]
  const query = useQuery({ queryKey: key, queryFn: () => alertsApi.get(id), refetchInterval: 10_000 })

  const onDone = (data: AlertDetail) => {
    queryClient.setQueryData(key, data)
    queryClient.invalidateQueries({ queryKey: ['alerts', 'list'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const setStatus = useMutation({ mutationFn: (status: string) => alertsApi.setStatus(id, status), onSuccess: onDone })
  const confirm = useMutation({ mutationFn: () => alertsApi.confirm(id), onSuccess: onDone })
  const enrich = useMutation({ mutationFn: (external: boolean) => alertsApi.enrich(id, external), onSuccess: onDone })

  const alert = query.data
  if (query.isPending) return <Loading />
  if (!alert) return <ErrorBox error={query.error ?? 'Alert not found.'} />

  const facts: [string, string][] = [
    ['Source address', alert.source_ip ?? '—'], ['Destination', alert.destination_ip ?? '—'],
    ['Account', alert.username ?? '—'], ['Asset', alert.asset_id ?? '—'],
    ['First event', formatTime(alert.first_event_at)], ['Last event', formatTime(alert.last_event_at)],
    ['Events', String(alert.event_count)], ['Score', alert.score?.toString() ?? '—'],
  ]

  return (
    <section>
      <Link to="/alerts" className="text-sm text-slate-400 hover:text-white">← Alerts</Link>
      <PageHeader
        title={alert.title}
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            <Badge>{alert.source_type.replace('_', ' ')}</Badge>
            {alert.analyst_confirmed && <Badge tone="good">confirmed by an analyst</Badge>}
            {alert.incident_id && (
              <Link to={`/incidents/${alert.incident_id}`} className="text-emerald-400 hover:underline">
                Incident #{alert.incident_id}
              </Link>
            )}
          </span>
        }
      />
      <ErrorBox error={setStatus.error ?? confirm.error ?? enrich.error} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="What happened">
            <p className="mb-4 text-sm text-slate-200">{alert.description}</p>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm md:grid-cols-4">
              {facts.map(([label, value]) => (
                <div key={label}>
                  <dt className="text-xs uppercase text-slate-500">{label}</dt>
                  <dd className="break-all font-mono text-xs text-slate-200">{value}</dd>
                </div>
              ))}
            </dl>
          </Card>

          <Card title={`Events (${alert.events.length})`}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="uppercase text-slate-500">
                  <tr><th className="py-1">Time</th><th>Type</th><th>Source</th><th>Destination</th><th>Account</th><th>Status</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {alert.events.map((event) => (
                    <tr key={event.id}>
                      <td className="py-1 text-slate-400">{new Date(event.timestamp).toLocaleTimeString()}</td>
                      <td>{event.event_type}</td>
                      <td>{event.source_ip ?? '—'}</td>
                      <td>{event.destination_ip ?? '—'}{event.destination_port ? `:${event.destination_port}` : ''}</td>
                      <td>{event.username ?? '—'}</td>
                      <td>{event.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card title="Detection details"><JsonBlock value={alert.details} /></Card>
        </div>

        <div className="space-y-4">
          <Card title="Actions">
            <div className="flex flex-wrap gap-2">
              {STATUS_ACTIONS.filter(([status]) => status !== alert.status).map(([status, label]) => (
                <Button key={status} onClick={() => setStatus.mutate(status)} disabled={setStatus.isPending}>{label}</Button>
              ))}
            </div>
            <div className="mt-3 border-t border-slate-800 pt-3">
              <Button variant="primary" onClick={() => confirm.mutate()} disabled={alert.analyst_confirmed || confirm.isPending}>
                {alert.analyst_confirmed ? 'Confirmed' : 'Confirm as a real finding'}
              </Button>
              <p className="mt-1 text-xs text-slate-500">Only a person can confirm an alert; the system never does.</p>
            </div>
          </Card>

          <Card title="MITRE ATT&CK (observed)">
            {alert.observed_mitre.length === 0 && <Empty>No technique is claimed for this alert.</Empty>}
            <ul className="space-y-2 text-sm">
              {alert.observed_mitre.map((technique) => (
                <li key={technique.id}>
                  <a href={technique.url} target="_blank" rel="noreferrer" className="font-medium text-emerald-400 hover:underline">
                    {technique.id}
                  </a>{' '}
                  {technique.name}
                  <div className="text-xs text-slate-500">{technique.tactics.map((t) => t.name).join(', ')}</div>
                </li>
              ))}
            </ul>
          </Card>

          <Card
            title="Threat intelligence"
            action={
              <div className="flex gap-1.5">
                <Button onClick={() => enrich.mutate(false)} disabled={enrich.isPending}>Local</Button>
                <Button onClick={() => enrich.mutate(true)} disabled={enrich.isPending}>+ external</Button>
              </div>
            }
          >
            <Enrichment data={alert.enrichment} />
          </Card>

          <AssistantPanel alertId={alert.id} />
        </div>
      </div>
    </section>
  )
}