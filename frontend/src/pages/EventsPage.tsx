import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState, type ChangeEvent } from 'react'
import { Link } from 'react-router'

import {
  Button, Card, Empty, ErrorBox, JsonBlock, Loading, PageHeader, Pager, SeverityBadge, StatusBadge, formatTime, inputClass,
} from '../components/ui'
import { eventsApi } from '../services/extra'

const LIMIT = 25
const TYPES = [
  'login_success', 'login_failure', 'network_connection', 'file_access',
  'privilege_change', 'data_transfer', 'endpoint_activity',
]

export function EventsPage() {
  const [type, setType] = useState('')
  const [severity, setSeverity] = useState('')
  const [sourceIp, setSourceIp] = useState('')
  const [username, setUsername] = useState('')
  const [offset, setOffset] = useState(0)
  const [live, setLive] = useState(true)
  const [selected, setSelected] = useState<number | null>(null)

  const query = useQuery({
    queryKey: ['events', 'list', { type, severity, sourceIp, username, offset }],
    queryFn: () =>
      eventsApi.list({
        event_type: type, severity, source_ip: sourceIp.trim(),
        username: username.trim().toLowerCase(), limit: LIMIT, offset,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: live && offset === 0 ? 3000 : false,
  })
  const detail = useQuery({
    queryKey: ['events', 'detail', selected],
    queryFn: () => eventsApi.get(selected as number),
    enabled: selected !== null,
  })

  const change = (setter: (value: string) => void) => (event: ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    setter(event.target.value)
    setOffset(0)
  }

  return (
    <section>
      <PageHeader
        title="Live events"
        subtitle="Normalized security events, newest first. Click a time to see the original record."
        actions={
          <Button variant={live ? 'primary' : 'default'} onClick={() => setLive((value) => !value)}>
            {live ? 'Live: on' : 'Live: paused'}
          </Button>
        }
      />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <select className={inputClass} value={type} onChange={change(setType)} aria-label="Event type">
          <option value="">All types</option>
          {TYPES.map((value) => <option key={value} value={value}>{value.replace(/_/g, ' ')}</option>)}
        </select>
        <select className={inputClass} value={severity} onChange={change(setSeverity)} aria-label="Event severity">
          <option value="">All severities</option>
          {['info', 'low', 'medium', 'high', 'critical'].map((value) => <option key={value} value={value}>{value}</option>)}
        </select>
        <input className={inputClass} placeholder="Source IP" value={sourceIp} onChange={change(setSourceIp)} />
        <input className={inputClass} placeholder="Account" value={username} onChange={change(setUsername)} />
      </div>

      <ErrorBox error={query.error} />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          {query.isPending && <Loading />}
          {query.data && query.data.items.length === 0 && <Empty>No events match. Run a simulation first.</Empty>}
          {query.data && query.data.items.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="uppercase text-slate-500">
                  <tr><th className="py-2">Time</th><th>Type</th><th>Severity</th><th>Source</th><th>Destination</th><th>Account</th><th>Status</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {query.data.items.map((event) => (
                    <tr key={event.id} className={selected === event.id ? 'bg-slate-800/60' : ''}>
                      <td className="py-1.5">
                        <button type="button" className="text-slate-300 hover:text-emerald-300" onClick={() => setSelected(event.id)}>
                          {new Date(event.timestamp).toLocaleTimeString()}
                        </button>
                      </td>
                      <td>{event.event_type.replace(/_/g, ' ')}</td>
                      <td><SeverityBadge severity={event.severity} /></td>
                      <td className="font-mono">{event.source_ip ?? '—'}</td>
                      <td className="font-mono">{event.destination_ip ?? '—'}{event.destination_port ? `:${event.destination_port}` : ''}</td>
                      <td>{event.username ?? '—'}</td>
                      <td><StatusBadge status={event.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {query.data && <Pager total={query.data.total} offset={offset} limit={LIMIT} onOffset={setOffset} />}
        </Card>

        <Card title="Event detail">
          {selected === null && <Empty>Select an event.</Empty>}
          {detail.isPending && selected !== null && <Loading />}
          <ErrorBox error={detail.error} />
          {detail.data && (
            <div className="space-y-3 text-sm">
              <p className="text-xs text-slate-400">{formatTime(detail.data.timestamp)} · received {formatTime(detail.data.ingested_at)}</p>
              <div>
                <div className="mb-1 text-xs uppercase text-slate-500">Alerts this event triggered</div>
                {detail.data.alerts.length === 0 && <span className="text-xs text-slate-600">None</span>}
                <ul className="space-y-1">
                  {detail.data.alerts.map((alert) => (
                    <li key={alert.id}>
                      <Link to={`/alerts/${alert.id}`} className="text-emerald-400 hover:underline">{alert.title}</Link>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="mb-1 text-xs uppercase text-slate-500">Original record</div>
                <JsonBlock value={detail.data.raw_event} />
              </div>
              {detail.data.normalized_details && (
                <div>
                  <div className="mb-1 text-xs uppercase text-slate-500">Normalized details</div>
                  <JsonBlock value={detail.data.normalized_details} />
                </div>
              )}
            </div>
          )}
        </Card>
      </div>
    </section>
  )
}