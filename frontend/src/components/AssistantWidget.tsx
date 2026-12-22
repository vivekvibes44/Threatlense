import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useMatch } from 'react-router'

import { alertsApi, incidentsApi } from '../services/threatlens'
import { AssistantPanel } from './AssistantPanel'
import { inputClass } from './ui'

/** Floating assistant: follows the alert or incident on screen, or lets you pick one. */
export function AssistantWidget() {
  const [open, setOpen] = useState(false)
  const [used, setUsed] = useState(false)
  const [picked, setPicked] = useState('')
  const onAlert = useMatch('/alerts/:alertId')?.params.alertId
  const onIncident = useMatch('/incidents/:incidentId')?.params.incidentId
  const pageRecord = onAlert ? `alert:${onAlert}` : onIncident ? `incident:${onIncident}` : ''
  const record = pageRecord || picked
  const [kind, id] = record.split(':')
  const needsPicker = open && !pageRecord

  const alerts = useQuery({
    queryKey: ['alerts', 'widget'],
    queryFn: () => alertsApi.list({ limit: 20, sort_by: 'created_at' }),
    enabled: needsPicker,
  })
  const incidents = useQuery({
    queryKey: ['incidents', 'widget'],
    queryFn: () => incidentsApi.list({ limit: 20, sort_by: 'last_observed_at' }),
    enabled: needsPicker,
  })

  return (
    <>
      {used && (
        <aside
          aria-label="AI assistant window"
          className={`fixed bottom-20 right-4 z-40 max-h-[75vh] w-[26rem] max-w-[calc(100vw-2rem)] overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 shadow-2xl shadow-black/60 ${open ? '' : 'hidden'}`}
        >
          <div className="space-y-2 p-3">
            {pageRecord ? (
              <p className="text-xs text-slate-400">About {kind} #{id}, the one on screen.</p>
            ) : (
              <select className={inputClass} value={picked} onChange={(e) => setPicked(e.target.value)} aria-label="Choose what to ask about">
                <option value="">Choose an alert or incident…</option>
                <optgroup label="Incidents">
                  {(incidents.data?.items ?? []).map((item) => (
                    <option key={item.id} value={`incident:${item.id}`}>#{item.id} {item.title.slice(0, 50)}</option>
                  ))}
                </optgroup>
                <optgroup label="Alerts">
                  {(alerts.data?.items ?? []).map((item) => (
                    <option key={item.id} value={`alert:${item.id}`}>#{item.id} {item.title.slice(0, 50)}</option>
                  ))}
                </optgroup>
              </select>
            )}
            {record ? (
              <AssistantPanel
                key={record}
                alertId={kind === 'alert' ? Number(id) : undefined}
                incidentId={kind === 'incident' ? Number(id) : undefined}
              />
            ) : (
              <p className="py-4 text-center text-sm text-slate-500">Pick something above and I will explain it.</p>
            )}
          </div>
        </aside>
      )}

      <button
        type="button"
        aria-label={open ? 'Close AI assistant' : 'Open AI assistant'}
        aria-expanded={open}
        onClick={() => { setOpen(!open); setUsed(true) }}
        className="fixed bottom-4 right-4 z-40 rounded-full bg-emerald-600 px-5 py-3 text-sm font-semibold text-white shadow-lg shadow-black/50 hover:bg-emerald-500"
      >
        {open ? '✕ Close' : '✦ Ask AI'}
      </button>
    </>
  )
}