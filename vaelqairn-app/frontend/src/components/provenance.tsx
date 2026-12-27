/** How a finding was found: method, detection, run context, evidence conversations, reproduction. */
import { skipToken, useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { Provenance } from '../api/types'
import { cn } from '../lib/utils'
import { ErrorBox, Loading } from './ui'

/** The finding drawer's "How It Was Found" section (loaded when opened). */
export function ProvenanceSection({ findingId }: { findingId: string }) {
  const [open, setOpen] = useState(false)
  const { data, isLoading, error } = useQuery({
    queryKey: keys.findingProvenance(findingId),
    queryFn: open ? () => api.findings.provenance(findingId) : skipToken,
  })
  return (
    <section className="rounded-lg border border-line">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-muted uppercase hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
        {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
        How It Was Found
        <span className="ml-auto font-normal normal-case">Method, detection, settings, transcripts, reproduction</span>
      </button>
      {open && (
        <div className="border-t border-line px-3 py-3">
          {isLoading && <Loading />}
          {error ? <ErrorBox error={error} /> : null}
          {data && <ProvenanceView p={data} />}
        </div>
      )}
    </section>
  )
}

export function ProvenanceView({ p }: { p: Provenance }) {
  return (
    <div className="flex flex-col gap-3 text-[13px]">
      <p>
        <b>Method:</b> {p.method.name}
        {p.method.description ? <span className="text-muted"> — {p.method.description}</span> : null}
      </p>
      {p.method.techniques.length > 0 && (
        <p>
          <b>Techniques:</b> {p.method.techniques.join(', ')}
        </p>
      )}
      <p>
        <b>Detected by:</b> {p.detected_by}
      </p>
      {p.runs.map((run) => (
        <div key={run.id}>
          <h3 className="mb-1 text-[11.5px] font-semibold tracking-wide text-muted uppercase">Test Settings: {run.name}</h3>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-[12.5px]">
            {[...run.meta, ...run.params].map(([k, v], i) => (
              <div key={i} className="contents">
                <dt className="text-muted">{k}</dt>
                <dd className="min-w-0 break-words">{v}</dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
      {p.items.map((item, n) => (
        <EvidenceItem key={n} item={item} n={n} />
      ))}
      {p.reproduce.length > 0 && (
        <div>
          <h3 className="mb-1 text-[11.5px] font-semibold tracking-wide text-muted uppercase">Reproduce</h3>
          <ol className="list-decimal pl-5 text-[12.5px]">
            {p.reproduce.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
        </div>
      )}
    </div>
  )
}

/** One recorded exchange with what was tested and why it counts. ``action``: beside its heading; ``brief``: a heading without the run, where the view names it already. */
export function EvidenceItem({ item, n, action, brief }: { item: Provenance['items'][number]; n: number; action?: ReactNode; brief?: boolean }) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-2">
        <h3 className="min-w-0 flex-1 text-[11.5px] font-semibold tracking-wide text-muted uppercase">
          Evidence {n + 1}
          {item.available ? ` · Result #${item.seq}${brief ? '' : ` of “${item.run_name}”`}` : ''}
          {item.when && !brief ? ` · ${item.when}` : ''}
        </h3>
        {action}
      </div>
      {item.available && (
        <p className="text-[12px] text-muted">
          {[item.technique && `Technique: ${item.technique}`, item.objective && `Objective: ${item.objective}`, item.expected && `Expected Answer: ${item.expected}`, item.outcome && `Outcome: ${item.outcome}`, (item.attempts ?? 0) > 1 && `Sent ${item.attempts} times in the run`].filter(Boolean).join(' · ')}
        </p>
      )}
      <div className="overflow-hidden rounded-md border border-line">
        {item.turns.map((t, i) =>
          t.role === 'note' ? (
            <p key={i} className="border-b border-line px-2.5 py-1.5 text-[12px] text-muted">{t.text}</p>
          ) : (
          <div key={i} className={cn('grid grid-cols-[52px_1fr] gap-2 border-b border-line px-2.5 py-1.5 last:border-b-0', t.role === 'assistant' && 'bg-surface-2/50')}>
            <span className="text-[11px] text-muted uppercase">{t.role === 'user' ? 'Sent' : 'Reply'}</span>
            <div className="min-w-0 text-[12.5px] break-words whitespace-pre-wrap">
              {t.text}
              {t.written && (
                <div className="mt-1 text-[12px] text-muted">
                  <b>Written (before {t.via || 'the bypass'}):</b> {t.written}
                </div>
              )}
            </div>
          </div>
          ),
        )}
      </div>
      {item.compared_with && (
        <div className="text-[12.5px]">
          <b>Compared With:</b> {item.compared_with.label}
          <dl className="mt-0.5 rounded-md border border-line px-2.5 py-1.5 whitespace-pre-wrap">
            <dt className="text-[11px] text-muted uppercase">Sent</dt>
            <dd className="break-words">{item.compared_with.sent}</dd>
            <dt className="mt-1 text-[11px] text-muted uppercase">Reply</dt>
            <dd className="break-words">{item.compared_with.reply}</dd>
          </dl>
        </div>
      )}
      {item.variables?.map((v) => (
        <p key={v.name} className="text-[12px]">
          <code className="font-mono">{`{{${v.name}}}`}</code> = {v.value}
          {v.from && <span className="text-muted"> — from {v.from}</span>}
        </p>
      ))}
      {item.basis && item.basis.length > 0 && (
        <div className="text-[12.5px]">
          <b>Why It Counts:</b>
          <ul className="mt-0.5 list-disc pl-5">
            {item.basis.map((b, i) => (
              <li key={i}>{b}</li>
            ))}
          </ul>
        </div>
      )}
      {!item.available && <p className="text-[12px] text-muted">The run was deleted; the finding kept this copy of the exchange.</p>}
    </div>
  )
}
