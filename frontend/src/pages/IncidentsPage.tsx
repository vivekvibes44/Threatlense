import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState, type ChangeEvent } from 'react'
import { Link } from 'react-router'

import { Badge, Card, Empty, ErrorBox, Loading, PageHeader, Pager, SeverityBadge, StatusBadge, inputClass, timeAgo } from '../components/ui'
import { incidentsApi } from '../services/threatlens'

const LIMIT = 15

export function IncidentsPage() {
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [offset, setOffset] = useState(0)
  const query = useQuery({
    queryKey: ['incidents', 'list', { severity, status, offset }],
    queryFn: () => incidentsApi.list({ severity, status, sort_by: 'last_observed_at', limit: LIMIT, offset }),
    placeholderData: keepPreviousData,
    refetchInterval: 10_000,
  })
  const change = (setter: (value: string) => void) => (event: ChangeEvent<HTMLSelectElement>) => {
    setter(event.target.value)
    setOffset(0)
  }

  return (
    <section>
      <PageHeader title="Incidents" subtitle="Related alerts grouped into one story, with the reasons they were grouped." />
      <div className="mb-4 grid grid-cols-2 gap-3 md:w-96">
        <select className={inputClass} value={severity} onChange={change(setSeverity)} aria-label="Severity">
          <option value="">All severities</option>
          {['critical', 'high', 'medium', 'low'].map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
        <select className={inputClass} value={status} onChange={change(setStatus)} aria-label="Status">
          <option value="">All statuses</option>
          {['open', 'investigating', 'contained', 'resolved', 'closed'].map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
      </div>
      <ErrorBox error={query.error} />
      <Card>
        {query.isPending && <Loading />}
        {query.data && query.data.items.length === 0 && <Empty>No incidents yet.</Empty>}
        {query.data && query.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr><th className="py-2">Severity</th><th>Incident</th><th>Status</th><th>Alerts</th><th>Techniques</th><th>Last activity</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {query.data.items.map((incident) => (
                  <tr key={incident.id} className="align-top">
                    <td className="py-2"><SeverityBadge severity={incident.severity} /></td>
                    <td className="max-w-md">
                      <Link to={`/incidents/${incident.id}`} className="hover:text-emerald-300">{incident.title}</Link>
                      <div className="font-mono text-xs text-slate-500">{incident.source_ips.join(', ')}</div>
                    </td>
                    <td><StatusBadge status={incident.status} /></td>
                    <td>{incident.alert_count}</td>
                    <td className="space-x-1">{incident.mitre_techniques.map((id) => <Badge key={id} tone="info">{id}</Badge>)}</td>
                    <td className="text-slate-400">{timeAgo(incident.last_observed_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {query.data && <Pager total={query.data.total} offset={offset} limit={LIMIT} onOffset={setOffset} />}
      </Card>
    </section>
  )
}