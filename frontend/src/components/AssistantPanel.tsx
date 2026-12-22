import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'

import { assistantApi } from '../services/threatlens'
import type { AssistantResponse } from '../types/api'
import { Button, Card, ErrorBox, Loading } from './ui'

const TASKS: Record<'alert' | 'incident', [string, string][]> = {
  alert: [['explain_alert', 'Explain this alert'], ['explain_behavior', 'Explain the behaviour']],
  incident: [
    ['summarize_incident', 'Summarize'], ['identify_evidence', 'Key evidence'],
    ['suggest_steps', 'Next steps'], ['generate_report', 'Draft report'],
  ],
}

const STYLES = [
  'text-sm leading-6 text-slate-200 break-words',
  '[&_h1]:mb-2 [&_h1]:mt-4 [&_h1]:text-base [&_h1]:font-semibold',
  '[&_h2]:mb-2 [&_h2]:mt-4 [&_h2]:text-base [&_h2]:font-semibold',
  '[&_h3]:mb-1 [&_h3]:mt-3 [&_h3]:font-semibold',
  '[&_p]:my-2 [&_p>strong:only-child]:text-emerald-300',
  '[&_strong]:font-semibold [&_strong]:text-white',
  '[&_ul]:my-2 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:pl-5 [&_li]:my-1',
  '[&_code]:rounded [&_code]:bg-slate-800 [&_code]:px-1 [&_code]:py-0.5 [&_code]:text-xs',
  '[&_pre]:overflow-x-auto [&_pre]:rounded [&_pre]:bg-slate-900 [&_pre]:p-3',
  '[&_table]:my-2 [&_table]:w-full [&_table]:text-left [&_th]:border-b [&_th]:border-slate-700 [&_th]:p-1.5',
  '[&_td]:border-b [&_td]:border-slate-800 [&_td]:p-1.5 [&_td]:align-top',
].join(' ')

/** Model output is untrusted: no raw HTML, links or images are rendered. */
function Answer({ result }: { result: AssistantResponse }) {
  return (
    <>
      {result.warnings.map((warning) => (
        <p key={warning} className="mb-2 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          {warning}
        </p>
      ))}
      <div className={STYLES}>
        <Markdown remarkPlugins={[remarkGfm]} disallowedElements={['a', 'img']} unwrapDisallowed>
          {result.answer}
        </Markdown>
      </div>
    </>
  )
}

/** Optional AI helper. It only writes text; it cannot change anything. */
export function AssistantPanel({ alertId, incidentId }: { alertId?: number; incidentId?: number }) {
  const kind = alertId ? 'alert' : 'incident'
  const [chosen, setChosen] = useState('')
  const [expanded, setExpanded] = useState(false)
  const [copied, setCopied] = useState(false)
  const status = useQuery({ queryKey: ['assistant', 'status'], queryFn: assistantApi.status, staleTime: 60_000 })
  const run = useMutation({
    mutationFn: (task: string) => assistantApi.run({ task, alert_id: alertId, incident_id: incidentId }),
  })

  const ask = (task: string) => {
    setChosen(task)
    setCopied(false)
    run.mutate(task)
  }
  const title = TASKS[kind].find(([task]) => task === chosen)?.[1] ?? 'Answer'
  const copy = async () => {
    await navigator.clipboard.writeText(run.data?.answer ?? '')
    setCopied(true)
  }

  return (
    <Card title="AI assistant" action={status.data?.model && <span className="text-xs text-slate-500">{status.data.model}</span>}>
      {status.isPending && <Loading />}
      <ErrorBox error={status.error} />
      {status.data && !status.data.enabled && (
        <p className="text-sm text-slate-400">
          The assistant is off. Set <code>LLM_PROVIDER</code>, <code>LLM_MODEL</code> and <code>LLM_API_KEY</code> in{' '}
          <code>backend\.env</code> and restart the API.
        </p>
      )}
      {status.data?.enabled && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            {TASKS[kind].map(([task, label]) => (
              <Button key={task} variant={chosen === task ? 'primary' : 'default'} onClick={() => ask(task)} disabled={run.isPending}>
                {label}
              </Button>
            ))}
          </div>

          {run.isPending && (
            <div className="animate-pulse space-y-2 rounded-lg bg-slate-950 p-4" role="status" aria-label="Writing the answer">
              <div className="h-3 w-1/3 rounded bg-slate-800" />
              <div className="h-3 w-full rounded bg-slate-800" />
              <div className="h-3 w-5/6 rounded bg-slate-800" />
              <div className="h-3 w-2/3 rounded bg-slate-800" />
            </div>
          )}
          <ErrorBox error={run.error} />

          {run.data && !run.isPending && (
            <div className="rounded-lg border border-slate-800 bg-slate-950">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2">
                <span className="text-sm font-medium">{title}</span>
                <span className="flex gap-2">
                  <Button onClick={copy}>{copied ? 'Copied' : 'Copy'}</Button>
                  <Button onClick={() => setExpanded(true)}>Expand</Button>
                </span>
              </div>
              <div className="max-h-96 overflow-y-auto px-4 py-2"><Answer result={run.data} /></div>
              <p className="border-t border-slate-800 px-4 py-2 text-xs text-slate-500">{run.data.disclaimer}</p>
            </div>
          )}

          <details className="text-xs text-slate-500">
            <summary className="cursor-pointer">What is sent to the provider?</summary>
            <p className="mt-1">{status.data.data_notice}</p>
          </details>
        </div>
      )}

      {expanded && run.data && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          onClick={() => setExpanded(false)}
          onKeyDown={(event) => event.key === 'Escape' && setExpanded(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={title}
            className="flex max-h-full w-full max-w-3xl flex-col rounded-lg border border-slate-700 bg-slate-950"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3">
              <span className="font-medium">{title}</span>
              <button type="button" autoFocus className="rounded border border-slate-700 px-3 py-1 text-sm" onClick={() => setExpanded(false)}>
                Close
              </button>
            </div>
            <div className="overflow-y-auto px-5 py-3"><Answer result={run.data} /></div>
          </div>
        </div>
      )}
    </Card>
  )
}