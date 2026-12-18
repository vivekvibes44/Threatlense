import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { useCurrentUser } from '../hooks/useAuth'
import { responseApi } from '../services/threatlens'
import type { IncidentDetail } from '../types/api'
import { Badge, Button, Card, Empty, ErrorBox, Field, StatusBadge, inputClass, timeAgo } from './ui'

const ACTIONS: [string, string][] = [
  ['block_ip', 'Block an IP address'], ['disable_account', 'Disable an account'], ['isolate_endpoint', 'Isolate an endpoint'],
]

export function ResponsePanel({ incident }: { incident: IncidentDetail }) {
  const queryClient = useQueryClient()
  const { data: me } = useCurrentUser()
  const list = useQuery({ queryKey: ['response-actions', 'all'], queryFn: responseApi.list, refetchInterval: 10_000 })
  const actions = (list.data?.items ?? []).filter((action) => action.incident_id === incident.id)

  const [actionType, setActionType] = useState('block_ip')
  const [target, setTarget] = useState('')
  const [reason, setReason] = useState('')
  const [comment, setComment] = useState('')

  const targets =
    actionType === 'block_ip' ? incident.source_ips
    : actionType === 'disable_account' ? incident.affected_users
    : incident.affected_assets

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['response-actions'] })
    queryClient.invalidateQueries({ queryKey: ['incidents'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const propose = useMutation({
    mutationFn: () => responseApi.propose({ incident_id: incident.id, action_type: actionType, target, reason }),
    onSuccess: () => { setReason(''); refresh() },
  })
  const approve = useMutation({ mutationFn: (id: number) => responseApi.approve(id, comment), onSuccess: refresh })
  const reject = useMutation({ mutationFn: (id: number) => responseApi.reject(id, comment), onSuccess: refresh })

  return (
    <Card title="Response (simulated)">
      <p className="mb-3 rounded bg-slate-950 p-2 text-xs text-slate-400">
        Actions are simulated: nothing is changed on any firewall, account or machine. A different person must approve each action.
      </p>

      <form className="mb-4 space-y-2" onSubmit={(event: FormEvent) => { event.preventDefault(); propose.mutate() }}>
        <Field label="Action">
          <select className={inputClass} value={actionType} onChange={(e) => { setActionType(e.target.value); setTarget('') }}>
            {ACTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </Field>
        <Field label="Target (must be part of this incident)">
          <select className={inputClass} value={target} onChange={(e) => setTarget(e.target.value)} required>
            <option value="">{targets.length ? 'Choose…' : 'Nothing available for this action'}</option>
            {targets.map((value) => <option key={value} value={value}>{value}</option>)}
          </select>
        </Field>
        <Field label="Reason">
          <input className={inputClass} value={reason} onChange={(e) => setReason(e.target.value)} minLength={3} required />
        </Field>
        <ErrorBox error={propose.error} />
        <Button variant="primary" type="submit" disabled={propose.isPending || !target}>Propose action</Button>
      </form>

      {actions.length === 0 && <Empty>No actions proposed.</Empty>}
      <ul className="space-y-3">
        {actions.map((action) => {
          const mine = action.proposed_by_username === me?.username
          return (
            <li key={action.id} className="rounded border border-slate-800 p-3 text-sm">
              <div className="mb-1 flex flex-wrap items-center gap-2">
                <Badge tone="info">{action.action_type.replace('_', ' ')}</Badge>
                <code>{action.target}</code>
                <StatusBadge status={action.status} />
              </div>
              <p className="text-slate-300">{action.reason}</p>
              <p className="text-xs text-slate-500">
                Proposed by {action.proposed_by_username} · {timeAgo(action.proposed_at)}
                {action.decided_by_username && ` · decided by ${action.decided_by_username}`}
              </p>
              {action.execution_result && (
                <p className="mt-1 text-xs text-emerald-300">{String(action.execution_result.notice ?? 'Executed (simulated).')}</p>
              )}
              {action.status === 'pending_approval' && (
                <div className="mt-2 space-y-2">
                  <input className={inputClass} placeholder="Comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} />
                  <div className="flex gap-2">
                    <Button variant="primary" onClick={() => approve.mutate(action.id)} disabled={mine || approve.isPending}>Approve</Button>
                    <Button variant="danger" onClick={() => reject.mutate(action.id)} disabled={reject.isPending}>Reject</Button>
                  </div>
                  {mine && <p className="text-xs text-amber-300">You proposed this, so someone else must approve it.</p>}
                  <ErrorBox error={approve.error ?? reject.error} />
                </div>
              )}
            </li>
          )
        })}
      </ul>
    </Card>
  )
}