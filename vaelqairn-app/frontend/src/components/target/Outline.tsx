/** How a target works: what is sent when, what is read from the answers, and what that means for a test. */
import { useQuery } from '@tanstack/react-query'
import { ArrowDownLeft, CircleCheck, Info, TriangleAlert } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { api } from '../../api/client'
import { keys } from '../../api/hooks'
import { payloadText, phaseGroups, splitUrl, stepsText, usedIn, type OutlineFact, type OutlineStep, type TargetOutline } from '../../lib/outline'
import { cn, errorMessage } from '../../lib/utils'
import { Highlighted } from '../placeholders'
import { Badge, Card, Loading } from '../ui'

/** The outline of a configuration, saved or not; it follows edits after a short pause. The system is not contacted. */
export function useOutline(connectorType: string, config: Record<string, unknown> | undefined) {
  const wanted = JSON.stringify([connectorType, config ?? null])
  const [key, setKey] = useState(wanted)
  useEffect(() => {
    if (wanted === key) return
    const t = setTimeout(() => setKey(wanted), 300)
    return () => clearTimeout(t)
  }, [wanted, key])
  return useQuery({
    queryKey: keys.targetOutline(key),
    queryFn: () => {
      const [type, cfg] = JSON.parse(key) as [string, Record<string, unknown>]
      return api.targets.outline(type, cfg)
    },
    enabled: !!config && !!connectorType,
    placeholderData: (before) => before, // no flicker while typing
    retry: false,
    gcTime: 60_000,
  })
}

function Address({ method, url }: { method: string; url: string }) {
  const { host, path } = splitUrl(url)
  return (
    <div className="flex min-w-0 items-start gap-2">
      <Badge tone="accent">{method}</Badge>
      <code className="min-w-0 pt-px font-mono text-xs break-all">
        {host && <span className="text-faint">{host}</span>}
        <Highlighted text={path} />
      </code>
    </div>
  )
}

function Payload({ label, text, open }: { label: string; text: string; open?: boolean }) {
  return (
    <details open={open} className="group">
      <summary className="w-fit cursor-pointer text-xs text-muted select-none hover:text-fg">{label}</summary>
      <pre className="mt-1.5 max-h-64 overflow-auto rounded-md border border-line bg-surface-2 px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap">
        <Highlighted text={text} />
      </pre>
    </details>
  )
}

function Step({ n, step, steps, last }: { n: number; step: OutlineStep; steps: readonly OutlineStep[]; last: boolean }) {
  const r = step.request
  const headers = r ? Object.entries({ ...r.headers }).filter(([, v]) => v) : []
  const query = r ? Object.entries(r.query) : []
  const hasBody = r != null && r.body !== null && r.body !== undefined && r.body !== ''
  return (
    <li className="relative flex gap-3 pb-4 last:pb-0">
      {!last && <span aria-hidden="true" className="absolute top-6 bottom-0 left-[11px] w-px bg-line" />}
      <span className="z-10 flex size-6 shrink-0 items-center justify-center rounded-full border border-line bg-surface text-xs font-medium text-muted tabular">{n}</span>
      <div className="flex min-w-0 flex-1 flex-col gap-1.5 pt-0.5">
        <div className="text-[13px]">
          <span className="font-medium">{step.title}</span>
          {step.detail && <span className="text-muted"> · {step.detail}</span>}
        </div>
        {r && <Address method={r.method} url={r.url} />}
        {step.frame !== null && step.frame !== undefined && <Payload label="Frame" text={payloadText(step.frame)} open />}
        {hasBody && <Payload label={r.body_format && r.body_format !== 'json' ? `Body (${r.body_format})` : 'Body'} text={payloadText(r.body)} open={step.phase !== 'login'} />}
        {query.length > 0 && <Payload label={`Query (${query.length})`} text={query.map(([k, v]) => `${k}=${v}`).join('\n')} />}
        {headers.length > 0 && <Payload label={`Headers (${headers.length})`} text={headers.map(([k, v]) => `${k}: ${v}`).join('\n')} />}
        {step.reads.length > 0 && (
          <ul className="flex flex-col gap-0.5 text-xs">
            {step.reads.map((read) => {
              const used = usedIn(read.placeholder, steps)
              // As the requests write it: a step can read `conversation_id` and `job.conversation_id`.
              const label = read.placeholder.replace(/[{}]/g, '') || read.name
              return (
                <li key={label} className="flex min-w-0 items-start gap-1.5">
                  <ArrowDownLeft aria-label="Read from the answer" className="mt-px size-3.5 shrink-0 text-ok" />
                  <span className="min-w-0 break-words">
                    <span className="font-medium">{read.name === 'reply' ? 'The reply' : label}</span>
                    <span className="text-muted"> {read.path ? 'from ' : 'is the whole text'}</span>
                    {read.path && <code className="font-mono">{read.path}</code>}
                    {used.length > 0 && <span className="text-muted">, sent in {stepsText(used)}</span>}
                  </span>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </li>
  )
}

export function OutlineSteps({ outline }: { outline: TargetOutline }) {
  const groups = phaseGroups(outline.steps)
  return (
    <div className="flex flex-col gap-4">
      {groups.map((g) => (
        <section key={g.phase} aria-label={g.title}>
          <h4 className="mb-2.5 text-[11px] font-semibold tracking-wide text-muted uppercase">{g.title}</h4>
          <ol>
            {g.steps.map(({ n, step }, i) => (
              <Step key={n} n={n} step={step} steps={outline.steps} last={i === g.steps.length - 1} />
            ))}
          </ol>
        </section>
      ))}
    </div>
  )
}

const FACT_ICON = {
  good: <CircleCheck aria-label="Good" className="size-4 text-ok" />,
  limit: <TriangleAlert aria-label="Limited" className="size-4 text-warn" />,
  info: <Info aria-label="Note" className="size-4 text-faint" />,
}

/** ``edit`` renders a link to the settings that decide a fact. */
export function OutlineFacts({ facts, edit }: { facts: readonly OutlineFact[]; edit?: (group: string) => ReactNode }) {
  return (
    <ul className="flex flex-col gap-3">
      {facts.map((f) => (
        <li key={f.key} className="flex gap-2.5">
          <span className="mt-px shrink-0">{FACT_ICON[f.state]}</span>
          <div className="min-w-0 flex-1 text-[13px]">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-xs text-muted">{f.label}</span>
              {f.group && edit?.(f.group)}
            </div>
            <div className="font-medium break-words">{f.value}</div>
            {f.hint && <p className="mt-0.5 text-xs leading-snug text-muted">{f.hint}</p>}
          </div>
        </li>
      ))}
    </ul>
  )
}

/** The "How It Works" card. ``aside``: put the facts below the steps instead of leaving them to the page. */
export function HowItWorks({ connectorType, config, title = 'How It Works', facts = false, className }: { connectorType: string; config: Record<string, unknown>; title?: string; facts?: boolean; className?: string }) {
  const { data, error, isLoading } = useOutline(connectorType, config)
  return (
    <Card title={title} subtitle={data && !error ? data.summary : undefined} bodyClassName="p-4" className={className}>
      {isLoading && <Loading />}
      {error ? (
        <p className="text-[13px] text-muted">These settings are not complete yet: {errorMessage(error)}</p>
      ) : (
        data && (
          <div className={cn('flex flex-col gap-5')}>
            <OutlineSteps outline={data} />
            {facts && data.facts.length > 0 && (
              <div className="border-t border-line pt-4">
                <OutlineFacts facts={data.facts} />
              </div>
            )}
          </div>
        )
      )}
    </Card>
  )
}
