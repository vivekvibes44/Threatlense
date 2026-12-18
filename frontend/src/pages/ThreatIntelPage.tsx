import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  Badge, Button, Card, Empty, ErrorBox, Loading, PageHeader, Pager, StatusBadge, inputClass,
} from '../components/ui'
import { mitreApi, threatIntelApi } from '../services/threatlens'

const LIMIT = 10

export function ThreatIntelPage() {
  const status = useQuery({ queryKey: ['threat-intel', 'status'], queryFn: threatIntelApi.status, staleTime: 60_000 })
  const mitre = useQuery({ queryKey: ['mitre'], queryFn: mitreApi.overview, staleTime: Infinity })

  const [value, setValue] = useState('')
  const [external, setExternal] = useState(false)
  const lookup = useMutation({ mutationFn: () => threatIntelApi.lookup(value, external) })

  const [reputation, setReputation] = useState('')
  const [type, setType] = useState('')
  const [search, setSearch] = useState('')
  const [offset, setOffset] = useState(0)
  const indicators = useQuery({
    queryKey: ['threat-intel', 'indicators', { reputation, type, search, offset }],
    queryFn: () => threatIntelApi.indicators({ reputation, indicator_type: type, q: search, limit: LIMIT, offset }),
    placeholderData: keepPreviousData,
  })

  return (
    <section>
      <PageHeader
        title="Threat intelligence"
        subtitle={
          <>Sources in use: {(status.data?.providers ?? []).join(', ') || '…'}. {status.data?.notice}</>
        }
      />

      <div className="mb-5 grid gap-4 lg:grid-cols-2">
        <Card title="Look up an indicator">
          <form className="space-y-3" onSubmit={(event: FormEvent) => { event.preventDefault(); lookup.mutate() }}>
            <input className={inputClass} placeholder="IP address, domain or file hash" value={value} onChange={(e) => setValue(e.target.value)} required />
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input type="checkbox" checked={external} onChange={(e) => setExternal(e.target.checked)} />
              Also ask external providers (needs API keys; public addresses only)
            </label>
            <Button variant="primary" type="submit" disabled={lookup.isPending}>Look up</Button>
          </form>
          <ErrorBox error={lookup.error} />
          {lookup.data && (
            <div className="mt-4 space-y-2 text-sm">
              <div className="flex items-center gap-2">
                <code>{lookup.data.value}</code>
                <Badge>{lookup.data.indicator_type.replace('_', ' ')}</Badge>
                <StatusBadge status={lookup.data.verdict} />
              </div>
              {lookup.data.results.map((result) => (
                <p key={result.provider} className="text-slate-300">
                  <span className="text-slate-500">{result.provider}:</span> {result.summary}
                </p>
              ))}
              {lookup.data.errors.map((error) => (
                <p key={error.provider} className="text-xs text-amber-300">{error.provider}: {error.message}</p>
              ))}
              {lookup.data.external_skipped_reason && (
                <p className="text-xs text-slate-500">{lookup.data.external_skipped_reason}</p>
              )}
              <p className="text-xs text-slate-500">Try 203.0.113.7 for a demo indicator.</p>
            </div>
          )}
        </Card>

        <Card title="MITRE ATT&CK coverage">
          {mitre.isPending && <Loading />}
          <ul className="space-y-2 text-sm">
            {(mitre.data?.techniques ?? []).map((technique) => (
              <li key={technique.id} className="flex items-start gap-2">
                <a href={technique.url} target="_blank" rel="noreferrer" className="w-20 shrink-0 font-medium text-emerald-400 hover:underline">
                  {technique.id}
                </a>
                <span>
                  {technique.name}
                  <span className="block text-xs text-slate-500">{technique.tactics.map((t) => t.name).join(', ')}</span>
                </span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Card title="Indicator list (demonstration data)">
        <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-3">
          <select className={inputClass} value={reputation} onChange={(e) => { setReputation(e.target.value); setOffset(0) }} aria-label="Reputation">
            <option value="">All reputations</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
          </select>
          <select className={inputClass} value={type} onChange={(e) => { setType(e.target.value); setOffset(0) }} aria-label="Type">
            <option value="">All types</option>
            <option value="ip">IP address</option>
            <option value="domain">Domain</option>
            <option value="file_hash">File hash</option>
          </select>
          <input className={inputClass} placeholder="Search value…" value={search} onChange={(e) => { setSearch(e.target.value); setOffset(0) }} />
        </div>
        {indicators.data && indicators.data.items.length === 0 && <Empty>No indicators match.</Empty>}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr><th className="py-2">Value</th><th>Type</th><th>Category</th><th>Reputation</th><th>Confidence</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(indicators.data?.items ?? []).map((item) => (
                <tr key={item.id}>
                  <td className="max-w-xs truncate py-2 font-mono text-xs">{item.value}</td>
                  <td>{item.indicator_type.replace('_', ' ')}</td>
                  <td className="text-slate-400">{item.threat_category.replace(/_/g, ' ')}</td>
                  <td><StatusBadge status={item.reputation} /></td>
                  <td>{item.confidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {indicators.data && <Pager total={indicators.data.total} offset={offset} limit={LIMIT} onOffset={setOffset} />}
      </Card>
    </section>
  )
}