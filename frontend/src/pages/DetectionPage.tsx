import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { Badge, Button, Card, Empty, ErrorBox, Loading, PageHeader, inputClass, timeAgo } from '../components/ui'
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
  const models = useQuery({ queryKey: ['anomaly', 'models'], queryFn: anomalyApi.models })
  const activate = useMutation({
    mutationFn: anomalyApi.activate,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['anomaly'] }),
  })

  const kaggle = (models.data ?? []).filter((model) => model.name.includes('UNSW'))
  const active = kaggle.find((model) => model.is_active)
  const metrics = active?.metrics ?? null
  const perCategory = Object.entries<Record<string, number>>(metrics?.per_scenario ?? {})

  return (
    <section>
      <PageHeader
        title="Detection & machine learning"
        subtitle={isAdmin ? 'Tune the rules and review the anomaly model.' : 'Read-only view. Only administrators can change rules or models.'}
      />

      <Card title="Anomaly model: Isolation Forest trained on UNSW-NB15" className="mb-5">
        {models.isPending && <Loading />}
        <ErrorBox error={models.error ?? activate.error} />
        {models.data && !active && <Empty>No UNSW-NB15 model is active. Run the training script or activate a version below.</Empty>}
        {active && (
          <>
            <p className="mb-3 text-sm text-slate-300">
              A public network-intrusion dataset from Kaggle. The model learned normal traffic only, from{' '}
              {active.training_windows.toLocaleString()} one-minute windows, and was tested on traffic it had not seen.
            </p>
            <div className="grid grid-cols-2 gap-2 text-center text-sm md:grid-cols-5">
              {[['Precision', metrics?.precision], ['Recall', metrics?.recall], ['F1', metrics?.f1],
                ['False-positive rate', metrics?.false_positive_rate], ['ROC AUC', metrics?.roc_auc]].map(([label, value]) => (
                <div key={String(label)} className="rounded border border-slate-800 p-2">
                  <div className="text-xs text-slate-500">{String(label)}</div>
                  <div className="text-lg font-semibold">{num(value)}</div>
                </div>
              ))}
            </div>
            {perCategory.length > 0 && (
              <ul className="mt-4 space-y-2 text-xs text-slate-300">
                {perCategory.map(([name, values]) => (
                  <li key={name}>
                    <div className="mb-0.5 flex justify-between">
                      <span>{name}</span>
                      <span>{values.detected}/{values.windows} attack windows caught</span>
                    </div>
                    <div className="h-2 rounded bg-slate-800">
                      <div className="h-2 rounded bg-emerald-500" style={{ width: `${(values.recall ?? 0) * 100}%` }} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <p className="mt-3 text-xs text-slate-500">
              Covers network behaviour only; logins are handled by the rules. Lab data, so real-world results would differ.
            </p>
          </>
        )}
        <ul className="mt-4 divide-y divide-slate-800 border-t border-slate-800 text-sm">
          {kaggle.map((model) => (
            <li key={model.id} className="flex flex-wrap items-center gap-3 py-2">
              <span>Version {model.version}</span>
              {model.is_active && <Badge tone="good">active</Badge>}
              <span className="text-slate-400">trained {timeAgo(model.trained_at)}</span>
              {isAdmin && !model.is_active && (
                <span className="ml-auto">
                  <Button onClick={() => activate.mutate(model.id)} disabled={activate.isPending}>Activate</Button>
                </span>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Detection rules">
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
    </section>
  )
}