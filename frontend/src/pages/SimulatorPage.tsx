import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { Badge, Button, Card, ErrorBox, Field, Loading, PageHeader, StatusBadge, inputClass, timeAgo } from '../components/ui'
import { simulationApi } from '../services/threatlens'

export function SimulatorPage() {
  const queryClient = useQueryClient()
  const scenarios = useQuery({ queryKey: ['simulations', 'scenarios'], queryFn: simulationApi.scenarios, staleTime: Infinity })
  const runs = useQuery({ queryKey: ['simulations', 'list'], queryFn: simulationApi.list, refetchInterval: 2000 })
  const [attack, setAttack] = useState('0.05')
  const [maxEvents, setMaxEvents] = useState('500')

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['simulations'] })
  const start = useMutation({ mutationFn: simulationApi.start, onSuccess: refresh })
  const stop = useMutation({ mutationFn: simulationApi.stop, onSuccess: refresh })
  const active = (runs.data?.items ?? []).find((run) => run.status === 'running')

  return (
    <section>
      <PageHeader
        title="Simulator"
        subtitle="Generates synthetic security events. Nothing here touches a real network."
      />
      <ErrorBox error={start.error ?? stop.error} />
      {active && (
        <div className="mb-4 flex items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          <span>
            Run #{active.id} ({active.scenario ?? 'random traffic'}) is running: {active.events_generated} events,{' '}
            {active.alerts_generated} alerts so far.
          </span>
          <Button variant="danger" onClick={() => stop.mutate(active.id)} disabled={stop.isPending}>
            Stop
          </Button>
        </div>
      )}

      <h2 className="mb-2 text-sm font-medium uppercase tracking-wide text-slate-400">Attack scenarios</h2>
      {scenarios.isPending && <Loading />}
      <div className="mb-6 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(scenarios.data ?? []).map((scenario) => (
          <Card key={scenario.key} title={scenario.name}>
            <p className="mb-3 text-sm text-slate-300">{scenario.description}</p>
            <div className="mb-3 flex flex-wrap gap-1.5">
              {scenario.techniques.map((id) => <Badge key={id} tone="info">{id}</Badge>)}
              {scenario.expected_rules.map((rule) => <Badge key={rule}>{rule}</Badge>)}
            </div>
            <Button
              variant="primary"
              disabled={Boolean(active) || start.isPending}
              onClick={() => start.mutate({ mode: 'scenario', scenario: scenario.key, interval_seconds: 0.5 })}
            >
              Run scenario
            </Button>
          </Card>
        ))}
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-2">
        <Card title="Baseline history (for machine learning)">
          <p className="mb-3 text-sm text-slate-300">
            Loads two hours of normal activity at once. Train the anomaly model on it from the Detection page.
          </p>
          <Button
            variant="primary"
            disabled={Boolean(active) || start.isPending}
            onClick={() =>
              start.mutate({
                mode: 'random', events_per_tick: 0, attack_probability: 0,
                backfill_minutes: 120, backfill_events_per_minute: 10,
              })
            }
          >
            Generate baseline history
          </Button>
        </Card>
        <Card title="Continuous random traffic">
          <div className="mb-3 grid grid-cols-2 gap-3">
            <Field label="Attack chance per second">
              <select className={inputClass} value={attack} onChange={(e) => setAttack(e.target.value)}>
                <option value="0">None</option>
                <option value="0.05">5%</option>
                <option value="0.15">15%</option>
                <option value="0.3">30%</option>
              </select>
            </Field>
            <Field label="Stop after (events)">
              <select className={inputClass} value={maxEvents} onChange={(e) => setMaxEvents(e.target.value)}>
                <option value="200">200</option>
                <option value="500">500</option>
                <option value="1000">1000</option>
                <option value="2000">2000</option>
              </select>
            </Field>
          </div>
          <Button
            variant="primary"
            disabled={Boolean(active) || start.isPending}
            onClick={() =>
              start.mutate({
                mode: 'random', interval_seconds: 1, attack_probability: Number(attack),
                max_events: Number(maxEvents), max_duration_seconds: 300,
              })
            }
          >
            Start random traffic
          </Button>
        </Card>
      </div>

      <Card title="Recent runs">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr><th className="py-2">Run</th><th>Type</th><th>Status</th><th>Events</th><th>Alerts</th><th>Started</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(runs.data?.items ?? []).map((run) => (
                <tr key={run.id}>
                  <td className="py-2">#{run.id}</td>
                  <td>{run.scenario ?? 'random'}</td>
                  <td><StatusBadge status={run.status} /></td>
                  <td>{run.events_generated}</td>
                  <td>{run.alerts_generated}</td>
                  <td className="text-slate-400">{timeAgo(run.started_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </section>
  )
}