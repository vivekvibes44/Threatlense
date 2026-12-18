import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, inputClass, timeAgo } from '../components/ui'
import { useCurrentUser } from '../hooks/useAuth'
import { anomalyApi, detectionApi } from '../services/threatlens'
import type { DetectionRule } from '../types/api'

const num = (value: unknown) => (typeof value === 'number' ? value.toFixed(2) : '—')

function RuleRow({ rule, canEdit }: { rule: DetectionRule; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const [enabled, setEnabled] = useState(rule.enabled)
  const [threshold, setThreshold] = useState(String(rule.threshold))
  const [windowSeconds, setWindowSeconds] = useState(String(rule.window_seconds))
  const [severity, setSeverity] = useState(rule.severity)
  const dirty =
    enabled !== rule.enabled || Number(threshold) !== rule.threshold ||
    Number(windowSeconds) !== rule.window_seconds || severity !== rule.severity
  const save = useMutation({
    mutationFn: () =>
      detectionApi.updateRule(rule.id, {
        enabled, threshold: Number(threshold), window_seconds: Number(windowSeconds), severity,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['rules'] }),
  })

  return (
    <tr className="align-top">
      <td className="py-2">
        <div className="font-medium">{rule.name}</div>
        <div className="max-w-md text-xs text-slate-500">{rule.description}</div>
        <div className="mt-1 space-x-1">{rule.mitre_techniques.map((id) => <Badge key={id} tone="info">{id}</Badge>)}</div>
        <ErrorBox error={save.error} />
      </td>
      <td><input type="checkbox" checked={enabled} disabled={!canEdit} onChange={(e) => setEnabled(e.target.checked)} aria-label={`Enable ${rule.name}`} /></td>
      <td><input className={`${inputClass} w-24`} type="number" min={1} value={threshold} disabled={!canEdit} onChange={(e) => setThreshold(e.target.value)} aria-label="Threshold" /></td>
      <td><input className={`${inputClass} w-28`} type="number" min={1} value={windowSeconds} disabled={!canEdit} onChange={(e) => setWindowSeconds(e.target.value)} aria-label="Window seconds" /></td>
      <td>
        <select className={`${inputClass} w-28`} value={severity} disabled={!canEdit} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
          {['low', 'medium', 'high', 'critical'].map((v) => <option key={v} value={v}>{v}</option>)}
        </select>
      </td>
      <td>{canEdit && <Button variant="primary" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>Save</Button>}</td>
    </tr>
  )
}

export function DetectionPage() {
  const { data: me } = useCurrentUser()
  const isAdmin = me?.role === 'administrator'
  const queryClient = useQueryClient()
  const rules = useQuery({ queryKey: ['rules'], queryFn: detectionApi.rules })
  const status = useQuery({ queryKey: ['anomaly', 'status'], queryFn: anomalyApi.status })
  const models = useQuery({ queryKey: ['anomaly', 'models'], queryFn: anomalyApi.models })

  const [contamination, setContamination] = useState('0.02')
  const [trees, setTrees] = useState('100')
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['anomaly'] })
  const train = useMutation({
    mutationFn: () => anomalyApi.train({ contamination: Number(contamination), n_estimators: Number(trees) }),
    onSuccess: refresh,
  })
  const activate = useMutation({ mutationFn: anomalyApi.activate, onSuccess: refresh })
  const evaluate = useMutation({ mutationFn: anomalyApi.evaluate, onSuccess: refresh })

  const data = status.data?.training_data
  const active = status.data?.active_model
  const metrics = active?.metrics ?? null
  const perScenario = Object.entries<Record<string, number | null>>(metrics?.per_scenario ?? {})

  return (
    <section>
      <PageHeader
        title="Detection & machine learning"
        subtitle={isAdmin ? 'Tune rules and train the anomaly model.' : 'Read-only view. Only administrators can change rules or train models.'}
      />

      <Card title="Detection rules" className="mb-5">
        {rules.isPending && <Loading />}
        <ErrorBox error={rules.error} />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr><th className="py-2">Rule</th><th>On</th><th>Threshold</th><th>Window (s)</th><th>Severity</th><th /></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(rules.data ?? []).map((rule) => <RuleRow key={rule.id} rule={rule} canEdit={isAdmin} />)}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Anomaly model (Isolation Forest)">
          {data && (
            <p className="mb-3 text-sm text-slate-300">
              Training data: {data.benign_windows} normal windows (about {data.minimum_benign_windows} needed),{' '}
              {data.attack_windows} attack windows for evaluation.
              {data.benign_windows < data.minimum_benign_windows && ' Generate baseline history in the Simulator first.'}
            </p>
          )}
          {isAdmin && (
            <div className="mb-3 grid grid-cols-2 gap-3">
              <Field label="Expected anomaly share">
                <select className={inputClass} value={contamination} onChange={(e) => setContamination(e.target.value)}>
                  <option value="0.01">1%</option><option value="0.02">2%</option><option value="0.05">5%</option>
                </select>
              </Field>
              <Field label="Trees">
                <select className={inputClass} value={trees} onChange={(e) => setTrees(e.target.value)}>
                  <option value="50">50</option><option value="100">100</option><option value="200">200</option>
                </select>
              </Field>
            </div>
          )}
          {isAdmin && <Button variant="primary" onClick={() => train.mutate()} disabled={train.isPending}>{train.isPending ? 'Training…' : 'Train model'}</Button>}
          <ErrorBox error={train.error ?? activate.error ?? evaluate.error} />
        </Card>

        <Card title="Active model quality">
          {!active && <Empty>No model is active yet.</Empty>}
          {active && (
            <>
              <p className="mb-2 text-xs text-slate-500">Version {active.version}, trained {timeAgo(active.trained_at)} on {active.training_windows} windows.</p>
              {metrics?.note ? <p className="text-sm text-slate-300">{String(metrics.note)}</p> : (
                <div className="grid grid-cols-3 gap-2 text-center text-sm">
                  {[['Precision', metrics?.precision], ['Recall', metrics?.recall], ['F1', metrics?.f1],
                    ['False-positive rate', metrics?.false_positive_rate], ['ROC AUC', metrics?.roc_auc]].map(([label, value]) => (
                    <div key={String(label)} className="rounded border border-slate-800 p-2">
                      <div className="text-xs text-slate-500">{String(label)}</div>
                      <div className="text-lg font-semibold">{num(value)}</div>
                    </div>
                  ))}
                </div>
              )}
              {perScenario.length > 0 && (
                <ul className="mt-3 space-y-1 text-xs text-slate-300">
                  {perScenario.map(([name, values]) => (
                    <li key={name} className="flex justify-between"><span>{name.replace(/_/g, ' ')}</span><span>recall {num(values.recall)} ({values.detected}/{values.windows})</span></li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-xs text-slate-500">Metrics come from simulator labels on held-out data. They show the pipeline works, not how it would perform on real traffic.</p>
            </>
          )}
        </Card>
      </div>

      <Card title="Model versions" className="mt-4">
        {(models.data ?? []).length === 0 && <Empty>No models trained yet.</Empty>}
        <ul className="divide-y divide-slate-800 text-sm">
          {(models.data ?? []).map((model) => (
            <li key={model.id} className="flex flex-wrap items-center gap-3 py-2">
              <span>v{model.version}</span>
              {model.is_active && <Badge tone="good">active</Badge>}
              <span className="text-slate-400">{timeAgo(model.trained_at)} · {model.training_windows} windows</span>
              {isAdmin && (
                <span className="ml-auto flex gap-2">
                  <Button onClick={() => evaluate.mutate(model.id)} disabled={evaluate.isPending}>Re-evaluate</Button>
                  <Button onClick={() => activate.mutate(model.id)} disabled={model.is_active || activate.isPending}>Activate</Button>
                </span>
              )}
            </li>
          ))}
        </ul>
      </Card>
    </section>
  )
}