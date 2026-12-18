import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState, type ChangeEvent } from 'react'
import { Link } from 'react-router'

import { Badge, Card, Empty, ErrorBox, Loading, PageHeader, Pager, SeverityBadge, StatusBadge, inputClass, timeAgo } from '../components/ui'
import { alertsApi } from '../services/threatlens'

const LIMIT = 15

export function AlertsPage() {
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [source, setSource] = useState('')
  const [sort, setSort] = useState('created_at')
  const [offset, setOffset] = useState(0)

  const query = useQuery({
    queryKey: ['alerts', 'list', { severity, status, source, sort, offset }],
    queryFn: () => alertsApi.list({ severity, status, source_type: source, sort_by: sort, limit: LIMIT, offset }),
    placeholderData: keepPreviousData,
    refetchInterval: 10_000,
  })

  const change = (setter: (value: string) => void) => (event: ChangeEvent<HTMLSelectElement>) => {
    setter(event.target.value)
    setOffset(0)
  }

  return (
    <section>
      <PageHeader title="Alerts" subtitle="Findings from detection rules, machine learning and threat intelligence." />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <select className={inputClass} value={severity} onChange={change(setSeverity)} aria-label="Severity">
          <option value="">All severities</option>
          {['critical', 'high', 'medium', 'low'].map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
        <select className={inputClass} value={status} onChange={change(setStatus)} aria-label="Status">
          <option value="">All statuses</option>
          {['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'].map((v) => (
            <option key={v} value={v}>{v.replace('_', ' ')}</option>
          ))}
        </select>
        <select className={inputClass} value={source} onChange={change(setSource)} aria-label="Source">
          <option value="">All sources</option>
          <option value="rule">Detection rule</option>
          <option value="ml_anomaly">ML anomaly</option>
          <option value="threat_intel">Threat intel</option>
        </select>
        <select className={inputClass} value={sort} onChange={change(setSort)} aria-label="Sort">
          <option value="created_at">Newest first</option>
          <option value="severity">Highest severity</option>
          <option value="last_event_at">Latest activity</option>
        </select>
      </div>

      <ErrorBox error={query.error} />
      <Card>
        {query.isPending && <Loading />}
        {query.data && query.data.items.length === 0 && <Empty>No alerts match these filters.</Empty>}
        {query.data && query.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-2">Severity</th><th>Alert</th><th>Source</th><th>Status</th>
                  <th>Events</th><th>Incident</th><th>Last activity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {query.data.items.map((alert) => (
                  <tr key={alert.id} className="align-top">
                    <td className="py-2"><SeverityBadge severity={alert.severity} /></td>
                    <td className="max-w-md">
                      <Link to={`/alerts/${alert.id}`} className="hover:text-emerald-300">{alert.title}</Link>
                      <div className="mt-0.5 flex gap-1.5">
                        <Badge>{alert.source_type.replace('_', ' ')}</Badge>
                        {alert.analyst_confirmed && <Badge tone="good">confirmed</Badge>}
                      </div>
                    </td>
                    <td className="font-mono text-xs text-slate-300">{alert.source_ip ?? '—'}</td>
                    <td><StatusBadge status={alert.status} /></td>
                    <td>{alert.event_count}</td>
                    <td>
                      {alert.incident_id
                        ? <Link to={`/incidents/${alert.incident_id}`} className="text-emerald-400 hover:underline">#{alert.incident_id}</Link>
                        : <span className="text-slate-600">—</span>}
                    </td>
                    <td className="text-slate-400">{timeAgo(alert.last_event_at)}</td>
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