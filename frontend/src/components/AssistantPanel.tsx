import { useMutation, useQuery } from '@tanstack/react-query'

import { assistantApi } from '../services/threatlens'
import { Button, Card, ErrorBox, Loading } from './ui'

const TASKS: Record<'alert' | 'incident', [string, string][]> = {
  alert: [['explain_alert', 'Explain this alert'], ['explain_behavior', 'Explain the behaviour']],
  incident: [
    ['summarize_incident', 'Summarize'], ['identify_evidence', 'Key evidence'],
    ['suggest_steps', 'Next steps'], ['generate_report', 'Draft report'],
  ],
}

/** Optional AI helper. It only writes text; it cannot change anything. */
export function AssistantPanel({ alertId, incidentId }: { alertId?: number; incidentId?: number }) {
  const kind = alertId ? 'alert' : 'incident'
  const status = useQuery({ queryKey: ['assistant', 'status'], queryFn: assistantApi.status, staleTime: 60_000 })
  const run = useMutation({
    mutationFn: (task: string) => assistantApi.run({ task, alert_id: alertId, incident_id: incidentId }),
  })

  return (
    <Card title="AI assistant">
      {status.isPending && <Loading />}
      {status.data && !status.data.enabled && (
        <p className="text-sm text-slate-400">
          The assistant is off. It is optional: set <code>LLM_PROVIDER</code>, <code>LLM_MODEL</code> and{' '}
          <code>LLM_API_KEY</code> in <code>backend\.env</code> and restart the API.
          {status.data.reason ? ` (${status.data.reason})` : ''}
        </p>
      )}
      {status.data?.enabled && (
        <>
          <p className="mb-3 text-xs text-slate-500">{status.data.data_notice}</p>
          <div className="mb-3 flex flex-wrap gap-2">
            {TASKS[kind].map(([task, label]) => (
              <Button key={task} onClick={() => run.mutate(task)} disabled={run.isPending}>{label}</Button>
            ))}
          </div>
          {run.isPending && <Loading label="Thinking…" />}
          <ErrorBox error={run.error} />
          {run.data && (
            <div className="space-y-2">
              {run.data.warnings.map((warning) => (
                <p key={warning} className="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                  {warning}
                </p>
              ))}
              <div className="whitespace-pre-wrap rounded bg-slate-950 p-3 text-sm text-slate-200">{run.data.answer}</div>
              <p className="text-xs text-slate-500">{run.data.disclaimer}</p>
            </div>
          )}
        </>
      )}
    </Card>
  )
}