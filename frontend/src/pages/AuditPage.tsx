import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState } from 'react'

import { Card, Empty, ErrorBox, Loading, PageHeader, Pager, StatusBadge, formatTime, inputClass } from '../components/ui'
import { useCurrentUser } from '../hooks/useAuth'
import { auditApi } from '../services/threatlens'

const LIMIT = 20

export function AuditPage() {
  const { data: me } = useCurrentUser()
  const isAdmin = me?.role === 'administrator'
  const [action, setAction] = useState('')
  const [outcome, setOutcome] = useState('')
  const [offset, setOffset] = useState(0)
  const query = useQuery({
    queryKey: ['audit', { action, outcome, offset }],
    queryFn: () => auditApi.list({ action, outcome, limit: LIMIT, offset }),
    placeholderData: keepPreviousData,
    enabled: isAdmin,
  })

  if (!isAdmin) return <Empty>The audit log is for administrators only.</Empty>

  return (
    <section>
      <PageHeader title="Audit log" subtitle="Who did what, when and from where. Passwords and tokens are never recorded." />
      <div className="mb-4 grid grid-cols-1 gap-3 md:w-[32rem] md:grid-cols-2">
        <input className={inputClass} placeholder="Action, e.g. auth.login" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0) }} />
        <select className={inputClass} value={outcome} onChange={(e) => { setOutcome(e.target.value); setOffset(0) }} aria-label="Outcome">
          <option value="">All outcomes</option>
          {['success', 'failure', 'blocked', 'denied'].map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
      </div>
      <ErrorBox error={query.error} />
      <Card>
        {query.isPending && <Loading />}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr><th className="py-2">Time</th><th>Action</th><th>Outcome</th><th>Actor</th><th>Target</th><th>Address</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(query.data?.items ?? []).map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2 text-xs text-slate-400">{formatTime(entry.occurred_at)}</td>
                  <td className="font-mono text-xs">{entry.action}</td>
                  <td><StatusBadge status={entry.outcome} /></td>
                  <td>{entry.actor_username ?? '—'}</td>
                  <td className="text-xs text-slate-400">{entry.target_type ? `${entry.target_type} ${entry.target_id ?? ''}` : '—'}</td>
                  <td className="font-mono text-xs text-slate-500">{entry.ip_address ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {query.data && <Pager total={query.data.total} offset={offset} limit={LIMIT} onOffset={setOffset} />}
      </Card>
    </section>
  )
}