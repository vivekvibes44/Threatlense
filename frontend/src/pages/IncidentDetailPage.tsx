import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'

import { AssistantPanel } from '../components/AssistantPanel'
import { InvestigationPanel } from '../components/InvestigationPanel'
import { ResponsePanel } from '../components/ResponsePanel'
import {
  Badge, Button, Card, Empty, ErrorBox, Loading, PageHeader, SeverityBadge, StatusBadge, formatTime, timeAgo,
} from '../components/ui'
import { useCurrentUser } from '../hooks/useAuth'
import { incidentsApi } from '../services/threatlens'
import type { IncidentDetail } from '../types/api'

const STATUS_ACTIONS: [string, string][] = [
  ['investigating', 'Investigating'], ['contained', 'Contained'], ['resolved', 'Resolved'], ['closed', 'Closed'],
]

function Chips({ label, values }: { label: string; values: string[] }) {
  return (
    <div>
      <div className="mb-1 text-xs uppercase text-slate-500">{label}</div>
      {values.length === 0 ? <span className="text-xs text-slate-600">—</span> : (
        <div className="flex flex-wrap gap-1.5">{values.map((v) => <Badge key={v}>{v}</Badge>)}</div>
      )}
    </div>
  )
}

export function IncidentDetailPage() {
  const id = Number(useParams().incidentId)
  const { data: me } = useCurrentUser()
  const queryClient = useQueryClient()
  const key = ['incidents', 'detail', id]
  const query = useQuery({ queryKey: key, queryFn: () => incidentsApi.get(id), refetchInterval: 10_000 })

  const update = useMutation({
    mutationFn: (body: { status?: string; assigned_to_user_id?: number | null }) => incidentsApi.update(id, body),
    onSuccess: (data: IncidentDetail) => {
      queryClient.setQueryData(key, data)
      queryClient.invalidateQueries({ queryKey: ['incidents', 'list'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })

  const incident = query.data
  if (query.isPending) return <Loading />
  if (!incident) return <ErrorBox error={query.error ?? 'Incident not found.'} />
  const assignedToMe = me !== undefined && me !== null && incident.assigned_to_user_id === me.id

  return (
    <section>
      <Link to="/incidents" className="text-sm text-slate-400 hover:text-white">← Incidents</Link>
      <PageHeader
        title={incident.title}
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={incident.severity} />
            <StatusBadge status={incident.status} />
            <span>{incident.alert_count} alert(s) · first seen {formatTime(incident.first_observed_at)}</span>
          </span>
        }
        actions={
          <div className="flex flex-wrap gap-2">
            {STATUS_ACTIONS.filter(([status]) => status !== incident.status).map(([status, label]) => (
              <Button key={status} onClick={() => update.mutate({ status })} disabled={update.isPending}>{label}</Button>
            ))}
            <Button onClick={() => update.mutate({ assigned_to_user_id: assignedToMe ? null : me?.id })} disabled={update.isPending}>
              {assignedToMe ? 'Unassign me' : 'Assign to me'}
            </Button>
          </div>
        }
      />
      <ErrorBox error={update.error} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="Summary">
            <p className="text-sm text-slate-200">{incident.description}</p>
          </Card>

          <Card title="Why these alerts were grouped">
            {incident.correlation_reasons.length === 0 && <Empty>This incident has a single alert.</Empty>}
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">
              {incident.correlation_reasons.map((reason) => <li key={reason}>{reason}</li>)}
            </ul>
          </Card>

          <Card title={`Alerts (${incident.alerts.length})`}>
            <ul className="divide-y divide-slate-800">
              {incident.alerts.map((alert) => (
                <li key={alert.id} className="flex items-center gap-3 py-2 text-sm">
                  <SeverityBadge severity={alert.severity} />
                  <Link to={`/alerts/${alert.id}`} className="min-w-0 flex-1 truncate hover:text-emerald-300">{alert.title}</Link>
                  <StatusBadge status={alert.status} />
                  <span className="text-xs text-slate-500">{timeAgo(alert.last_event_at)}</span>
                </li>
              ))}
            </ul>
          </Card>

          <InvestigationPanel incident={incident} />
        </div>

        <div className="space-y-4">
          <Card title="Entities">
            <div className="space-y-3">
              <Chips label="Source addresses" values={incident.source_ips} />
              <Chips label="Destination addresses" values={incident.destination_ips} />
              <Chips label="Accounts" values={incident.affected_users} />
              <Chips label="Assets" values={incident.affected_assets} />
            </div>
          </Card>

          <Card title="MITRE ATT&CK (observed)">
            {incident.observed_mitre.length === 0 && <Empty>None.</Empty>}
            <ul className="space-y-2 text-sm">
              {incident.observed_mitre.map((technique) => (
                <li key={technique.id}>
                  <a href={technique.url} target="_blank" rel="noreferrer" className="font-medium text-emerald-400 hover:underline">{technique.id}</a>{' '}
                  {technique.name}
                  <div className="text-xs text-slate-500">{technique.tactics.map((t) => t.name).join(', ')}</div>
                </li>
              ))}
            </ul>
          </Card>

          <ResponsePanel incident={incident} />
          <AssistantPanel incidentId={incident.id} />
        </div>
      </div>
    </section>
  )
}