import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { investigationsApi, mitreApi } from '../services/threatlens'
import type { Dict, IncidentDetail, InvestigationDetail } from '../types/api'
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, StatusBadge, formatTime, inputClass } from './ui'

function UpdateForm({ detail }: { detail: InvestigationDetail }) {
  const queryClient = useQueryClient()
  const [findings, setFindings] = useState(detail.findings ?? '')
  const [conclusion, setConclusion] = useState(detail.conclusion ?? '')
  const closed = detail.status === 'closed'
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => investigationsApi.update(detail.id, body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['investigation'] }),
  })

  return (
    <div className="space-y-3">
      <Field label="Findings">
        <textarea className={inputClass} rows={3} value={findings} onChange={(e) => setFindings(e.target.value)} disabled={closed} />
      </Field>
      <Field label="Conclusion (required to close)">
        <textarea className={inputClass} rows={2} value={conclusion} onChange={(e) => setConclusion(e.target.value)} disabled={closed} />
      </Field>
      <ErrorBox error={save.error} />
      {!closed && (
        <div className="flex gap-2">
          <Button onClick={() => save.mutate({ findings, conclusion: conclusion || undefined, status: 'in_progress' })} disabled={save.isPending}>
            Save
          </Button>
          <Button variant="primary" onClick={() => save.mutate({ findings, conclusion, status: 'closed' })} disabled={save.isPending}>
            Close investigation
          </Button>
        </div>
      )}
    </div>
  )
}

export function InvestigationPanel({ incident }: { incident: IncidentDetail }) {
  const queryClient = useQueryClient()
  const id = incident.investigation_id
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['investigation'] })
    queryClient.invalidateQueries({ queryKey: ['incidents'] })
  }

  const detail = useQuery({ queryKey: ['investigation', id], queryFn: () => investigationsApi.get(id as number), enabled: id !== null })
  const timeline = useQuery({ queryKey: ['investigation', id, 'timeline'], queryFn: () => investigationsApi.timeline(id as number), enabled: id !== null })
  const mitre = useQuery({ queryKey: ['mitre'], queryFn: mitreApi.overview, staleTime: Infinity })

  const open = useMutation({ mutationFn: () => investigationsApi.open(incident.id), onSuccess: refresh })

  const [content, setContent] = useState('')
  const [noteType, setNoteType] = useState('note')
  const [technique, setTechnique] = useState('')
  const addNote = useMutation({
    mutationFn: () =>
      investigationsApi.addNote(id as number, {
        content, note_type: noteType, mitre_technique: noteType === 'hypothesis' && technique ? technique : undefined,
      }),
    onSuccess: () => { setContent(''); refresh() },
  })

  const [evidenceType, setEvidenceType] = useState('alert')
  const [evidenceText, setEvidenceText] = useState('')
  const [relatedId, setRelatedId] = useState('')
  const addEvidence = useMutation({
    mutationFn: () =>
      investigationsApi.addEvidence(id as number, {
        evidence_type: evidenceType, description: evidenceText,
        related_record_id: evidenceType === 'observation' || !relatedId ? undefined : Number(relatedId),
      }),
    onSuccess: () => { setEvidenceText(''); refresh() },
  })

  if (id === null) {
    return (
      <Card title="Investigation">
        <p className="mb-3 text-sm text-slate-400">No investigation has been opened for this incident.</p>
        <ErrorBox error={open.error} />
        <Button variant="primary" onClick={() => open.mutate()} disabled={open.isPending}>Open investigation</Button>
      </Card>
    )
  }
  if (detail.isPending) return <Card title="Investigation"><Loading /></Card>
  const inv = detail.data
  if (!inv) return <Card title="Investigation"><ErrorBox error={detail.error} /></Card>

  const closed = inv.status === 'closed'
  const observed: Dict[] = inv.mitre?.observed ?? []
  const hypotheses: Dict[] = inv.mitre?.hypotheses ?? []

  return (
    <Card title="Investigation" action={<StatusBadge status={inv.status} />}>
      <div className="space-y-5">
        <UpdateForm key={inv.updated_at} detail={inv} />

        <div>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">ATT&CK: observed vs hypothesis</h3>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded border border-slate-800 p-3">
              <div className="mb-1 text-xs text-emerald-400">Observed (from detections)</div>
              {observed.length === 0 && <span className="text-xs text-slate-500">None</span>}
              {observed.map((t) => <div key={t.id} className="text-sm">{t.id} {t.name}</div>)}
            </div>
            <div className="rounded border border-amber-500/30 p-3">
              <div className="mb-1 text-xs text-amber-300">Hypothesis (analyst guesses)</div>
              {hypotheses.length === 0 && <span className="text-xs text-slate-500">None</span>}
              {hypotheses.map((h, index) => (
                <div key={index} className="text-sm">{h.technique?.id ?? h.technique_id} {h.technique?.name ?? ''}</div>
              ))}
            </div>
          </div>
        </div>

        <div>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Notes</h3>
          {inv.notes.length === 0 && <Empty>No notes yet.</Empty>}
          <ul className="mb-3 space-y-2">
            {inv.notes.map((note) => (
              <li key={note.id} className="rounded border border-slate-800 p-2 text-sm">
                <div className="mb-1 flex items-center gap-2 text-xs text-slate-500">
                  <Badge tone={note.note_type === 'hypothesis' ? 'medium' : 'muted'}>{note.note_type}</Badge>
                  {note.mitre_technique && <Badge tone="info">{note.mitre_technique}</Badge>}
                  {note.author_username} · {formatTime(note.created_at)}
                </div>
                {note.content}
              </li>
            ))}
          </ul>
          {!closed && (
            <form
              className="space-y-2"
              onSubmit={(event: FormEvent) => { event.preventDefault(); addNote.mutate() }}
            >
              <textarea className={inputClass} rows={2} placeholder="Add a note or hypothesis…" value={content} onChange={(e) => setContent(e.target.value)} required />
              <div className="flex flex-wrap items-center gap-2">
                <select className={`${inputClass} w-auto`} value={noteType} onChange={(e) => setNoteType(e.target.value)} aria-label="Note type">
                  <option value="note">Note</option>
                  <option value="hypothesis">Hypothesis</option>
                </select>
                {noteType === 'hypothesis' && (
                  <select className={`${inputClass} w-auto`} value={technique} onChange={(e) => setTechnique(e.target.value)} aria-label="Technique">
                    <option value="">Technique…</option>
                    {(mitre.data?.techniques ?? []).map((t) => <option key={t.id} value={t.id}>{t.id} {t.name}</option>)}
                  </select>
                )}
                <Button variant="primary" type="submit" disabled={addNote.isPending}>Add</Button>
              </div>
              <ErrorBox error={addNote.error} />
            </form>
          )}
        </div>

        <div>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Evidence</h3>
          {inv.evidence.length === 0 && <Empty>No evidence attached.</Empty>}
          <ul className="mb-3 space-y-1 text-sm">
            {inv.evidence.map((item) => (
              <li key={item.id}>
                <Badge>{item.evidence_type}</Badge> {item.description}
                {item.related_record_id ? <span className="text-slate-500"> (#{item.related_record_id})</span> : null}
              </li>
            ))}
          </ul>
          {!closed && (
            <form
              className="space-y-2"
              onSubmit={(event: FormEvent) => { event.preventDefault(); addEvidence.mutate() }}
            >
              <input className={inputClass} placeholder="Describe the evidence" value={evidenceText} onChange={(e) => setEvidenceText(e.target.value)} required />
              <div className="flex flex-wrap items-center gap-2">
                <select className={`${inputClass} w-auto`} value={evidenceType} onChange={(e) => { setEvidenceType(e.target.value); setRelatedId('') }} aria-label="Evidence type">
                  <option value="alert">Alert</option>
                  <option value="event">Event (id)</option>
                  <option value="indicator">Indicator (id)</option>
                  <option value="observation">Observation</option>
                </select>
                {evidenceType === 'alert' && (
                  <select className={`${inputClass} w-auto`} value={relatedId} onChange={(e) => setRelatedId(e.target.value)} aria-label="Alert" required>
                    <option value="">Choose alert…</option>
                    {incident.alerts.map((alert) => <option key={alert.id} value={alert.id}>#{alert.id} {alert.title.slice(0, 40)}</option>)}
                  </select>
                )}
                {(evidenceType === 'event' || evidenceType === 'indicator') && (
                  <input className={`${inputClass} w-28`} type="number" min={1} placeholder="id" value={relatedId} onChange={(e) => setRelatedId(e.target.value)} />
                )}
                <Button variant="primary" type="submit" disabled={addEvidence.isPending}>Attach</Button>
              </div>
              <ErrorBox error={addEvidence.error} />
            </form>
          )}
        </div>

        <div>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Timeline</h3>
          {timeline.isPending && <Loading />}
          <ol className="max-h-72 space-y-1.5 overflow-auto border-l border-slate-700 pl-3 text-xs">
            {(timeline.data ?? []).map((item, index) => (
              <li key={index}>
                <span className="text-slate-500">{new Date(item.timestamp).toLocaleTimeString()}</span>{' '}
                <Badge>{item.kind}</Badge> <span className="text-slate-200">{item.title}</span>
                {item.actor && <span className="text-slate-500"> · {item.actor}</span>}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Card>
  )
}