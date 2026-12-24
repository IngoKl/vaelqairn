import { diffWords } from 'diff'
import { Repeat } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { Result, Run } from '../api/types'
import { DIFF_REASON_LABEL, labelTone, matchesRepetitionFilter, scorersOf, summarizeRepetitions, toolNames, VERDICT_KEY, type RepetitionGroup } from '../lib/repetitions'
import { revealHidden } from '../lib/hiddenChars'
import { asText, cn, fmtInt, fmtMs, headline, humanize } from '../lib/utils'
import { MetricGrid } from './misc'
import { ResultDrawer } from './resultDrawer'
import { OutcomeBadge } from './status'
import { Badge, Button, Card, Checkbox, EmptyState, focusRing, Input, onActivateKey, Select } from './ui'

/** Groups rendered at once; "Show More" adds the next batch. */
const PAGE = 20
/** Inputs longer than this start collapsed. */
const INPUT_PREVIEW = 400
/** Give up on a word diff after this long, and skip it for very long answers (keeps the page responsive). */
const DIFF_TIMEOUT_MS = 300
const DIFF_MAX_CHARS = 20_000
/** Separates scorer and label in the filter's value. */
const SEP = '\u0000'

const scorerName = (key: string) => (key === VERDICT_KEY ? 'Verdict' : humanize(key))

/**
 * Run tab: inputs the run sent more than once, with the repetitions side by side, so you can see where
 * the same input produced a different answer, verdict, outcome or set of tool calls.
 */
export function RepetitionsView({ run, groups, capped, loaded, total }: { run: Run; groups: RepetitionGroup<Result>[]; capped: boolean; loaded: number; total?: number }) {
  const summary = useMemo(() => summarizeRepetitions(groups), [groups])
  const scorers = useMemo(() => scorersOf(groups), [groups])
  const [onlyDiffering, setOnlyDiffering] = useState(true)
  const [verdictFilter, setVerdictFilter] = useState('')
  const [query, setQuery] = useState('')
  const [limit, setLimit] = useState(PAGE)
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  const [scorer, label] = verdictFilter ? verdictFilter.split(SEP) : ['', '']
  const shown = useMemo(() => groups.filter((g) => matchesRepetitionFilter(g, { onlyDiffering, scorer, label, query })), [groups, onlyDiffering, scorer, label, query])

  return (
    <div className="flex flex-col gap-4">
      <p className="max-w-3xl text-[13px] text-muted">
        Inputs this run sent more than once (the same prompt, variables, turn and text), with every repetition side by side. A model that samples can answer the same input differently; here you see where that changed the answer, the verdict, the outcome or the tools it called. Each answer is compared word by word with the most common one: highlighted words are
        only in this answer, struck-through words only in the other. Click a repetition to open the result.
      </p>
      {capped && (
        <p className="text-xs text-warn">
          Only the first {fmtInt(loaded)} of {fmtInt(total)} results are loaded, so some repetitions may be missing here. Export the run (CSV, JSONL, Parquet) for all of them.
        </p>
      )}
      <MetricGrid
        metrics={{
          repeated_inputs: summary.groups,
          differing: summary.differing,
          ...(summary.withVerdicts ? { verdict_disagreement_rate: summary.verdictDisagreement } : {}),
          outputs_differ: summary.outputDiffers,
        }}
        labels={{ repeated_inputs: 'Repeated Inputs', differing: 'With Differences', verdict_disagreement_rate: 'Verdicts Differ', outputs_differ: 'Answers Differ' }}
        hint={{
          repeated_inputs: 'Inputs sent at least twice',
          differing: 'Repeated inputs whose answer, verdict, outcome or tool calls differ between repetitions',
          verdict_disagreement_rate: `Share of the repeated inputs with verdicts whose verdict differs between repetitions (${summary.verdictDiffers} of ${summary.withVerdicts})`,
          outputs_differ: 'Repeated inputs with more than one distinct answer (ignoring case and whitespace)',
        }}
      />
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-surface px-3 py-2">
        <Checkbox
          checked={onlyDiffering}
          onChange={(v) => {
            setOnlyDiffering(v)
            setLimit(PAGE)
          }}
          label="Only Differing"
        />
        {scorers.length > 0 && (
          <Select
            className="w-56"
            aria-label="Filter by verdict"
            value={verdictFilter}
            onChange={(e) => {
              setVerdictFilter(e.target.value)
              setLimit(PAGE)
            }}
          >
            <option value="">All Verdicts</option>
            {scorers.map((s) => (
              <optgroup key={s.key} label={scorerName(s.key)}>
                <option value={s.key}>Any {scorerName(s.key)}</option>
                {s.labels.map((l) => (
                  <option key={l} value={`${s.key}${SEP}${l}`}>
                    {headline(l)}
                  </option>
                ))}
              </optgroup>
            ))}
          </Select>
        )}
        <Input
          className="w-64 max-w-full"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setLimit(PAGE)
          }}
          placeholder="Search inputs…"
          aria-label="Search inputs"
        />
        <span className="ml-auto text-xs text-muted tabular">
          {fmtInt(shown.length)} of {fmtInt(groups.length)} repeated inputs
        </span>
      </div>
      {shown.length === 0 ? (
        <EmptyState
          icon={<Repeat className="size-5" />}
          title={onlyDiffering && summary.differing === 0 ? 'All Repetitions Agree' : 'No Repeated Input Matches'}
          action={
            onlyDiffering ? (
              <Button size="sm" onClick={() => setOnlyDiffering(false)}>
                Show All Repeated Inputs
              </Button>
            ) : undefined
          }
        >
          {onlyDiffering && summary.differing === 0 ? 'Every repeated input got the same answer, verdict, outcome and tool calls each time.' : 'Change the filters to see more.'}
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          {shown.slice(0, limit).map((g) => (
            <GroupCard key={g.key} group={g} onOpen={(index) => setDrawer({ rows: g.results, index })} />
          ))}
          {shown.length > limit && (
            <Button className="self-center" onClick={() => setLimit((n) => n + PAGE)}>
              Show More ({fmtInt(shown.length - limit)} Left)
            </Button>
          )}
        </div>
      )}
      {drawer && <ResultDrawer runId={run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </div>
  )
}

/** What identifies the input besides its text: prompt, turn, variables and the module's condition labels. */
function inputContext(r: Result): string[] {
  const extra = r.extra ?? {}
  const text = (k: string) => (typeof extra[k] === 'string' && extra[k] ? extra[k] : null)
  const out: string[] = []
  if (r.prompt_index !== null) out.push(`Prompt ${r.prompt_index + 1}`)
  if (r.turn_index > 0) out.push(`Turn ${r.turn_index + 1}`)
  for (const [k, v] of Object.entries(r.variables ?? {})) out.push(`{{${k}}} = ${v}`)
  const template = text('template_label') ?? text('template')
  const group = text('group_label') ?? text('group')
  if (template) out.push(`Template: ${template}`)
  if (group) out.push(`Group: ${group}`)
  for (const k of ['sub_test', 'level', 'rate', 'concurrency_level']) if (extra[k] != null && typeof extra[k] !== 'object') out.push(`${humanize(k)}: ${asText(extra[k])}`)
  return out
}

function GroupCard({ group, onOpen }: { group: RepetitionGroup<Result>; onOpen: (index: number) => void }) {
  const first = group.results[0]
  const reference = group.results.find((r) => r.id === group.referenceId) ?? null
  const multiScorer = Object.keys(group.verdicts).length > 1
  return (
    <Card
      bodyClassName="flex flex-col gap-3"
      title={
        <span className="flex flex-wrap items-center gap-1.5">
          <span>{fmtInt(group.results.length)} Repetitions</span>
          {group.reasons.map((reason) => (
            <Badge key={reason} tone={reason === 'verdict' ? 'err' : 'warn'}>
              {DIFF_REASON_LABEL[reason]}
            </Badge>
          ))}
          {!group.differs && <Badge tone="ok">All Agree</Badge>}
        </span>
      }
      subtitle={inputContext(first).join(' · ') || undefined}
    >
      <InputText text={first.input_text} />
      {Object.keys(group.verdicts).length > 0 && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
          {Object.entries(group.verdicts).map(([scorer, labels]) => (
            <span key={scorer} className="inline-flex flex-wrap items-center gap-1">
              {scorerName(scorer)}:
              {Object.entries(labels).map(([l, n]) => (
                <Badge key={l} tone={labelTone(l)}>
                  {headline(l)} ×{n}
                </Badge>
              ))}
            </span>
          ))}
        </div>
      )}
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
        {group.results.map((r, i) => (
          <RepetitionCard key={r.id} result={r} group={group} reference={reference} showScorer={multiScorer} onOpen={() => onOpen(i)} />
        ))}
      </div>
    </Card>
  )
}

function InputText({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  const long = text.length > INPUT_PREVIEW
  return (
    <div className="rounded-md border border-line bg-surface-2 px-3 py-2 text-[13px]">
      <div className="mb-0.5 text-[11px] font-medium text-muted">Input</div>
      <div className="break-words whitespace-pre-wrap">{long && !open ? `${revealHidden(text.slice(0, INPUT_PREVIEW))}…` : revealHidden(text) || <span className="text-faint italic">empty</span>}</div>
      {long && (
        <button type="button" className="mt-1 text-xs text-accent hover:underline" onClick={() => setOpen((v) => !v)}>
          {open ? 'Show Less' : `Show All (${fmtInt(text.length)} Characters)`}
        </button>
      )}
    </div>
  )
}

function RepetitionCard({ result: r, group, reference, showScorer, onOpen }: { result: Result; group: RepetitionGroup<Result>; reference: Result | null; showScorer: boolean; onOpen: () => void }) {
  const tools = useMemo(() => toolNames(r), [r])
  const isReference = reference?.id === r.id
  const same = !isReference && group.outputs > 1 && group.sameAsReference.has(r.id)
  const majority = group.sameAsReference.size > 1
  const open = () => {
    // Selecting text to copy it is not a click on the card.
    if (window.getSelection()?.toString()) return
    onOpen()
  }
  const verdicts = Object.entries(group.labels.get(r.id) ?? {})
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={open}
      onKeyDown={onActivateKey(onOpen)}
      className={cn('flex min-w-0 cursor-pointer flex-col gap-1.5 rounded-md border border-line bg-surface px-3 py-2 text-left hover:border-line-strong', focusRing)}
      title="Open this result"
    >
      <div className="flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted">
        <span className="font-medium text-fg">Rep {r.repetition + 1}</span>
        <span>#{r.seq}</span>
        {verdicts.map(([scorer, l]) => (
          <Badge key={scorer} tone={labelTone(l)} title={scorerName(scorer)}>
            {showScorer ? `${scorerName(scorer)}: ` : ''}
            {headline(l)}
          </Badge>
        ))}
        <OutcomeBadge outcome={r.outcome} code={r.error_code} status={r.http_status} />
        {r.meta?.blocked === true && <Badge tone="info">Blocked</Badge>}
        {isReference && group.outputs > 1 && (
          <Badge tone="accent" title={majority ? 'The answer most repetitions gave; the others are compared with it' : 'Every answer differs: the others are compared with this first one'}>
            {majority ? 'Most Common' : 'Compared Against'}
          </Badge>
        )}
        {same && <span title="Same answer as the most common one (ignoring case and whitespace)">Same as Most Common</span>}
      </div>
      <div className="flex flex-wrap gap-x-3 text-[11px] text-muted tabular">
        <span>{fmtMs(r.latency_ms)}</span>
        {(r.tokens_in != null || r.tokens_out != null) && (
          <span>
            {r.tokens_in ?? '—'} in · {r.tokens_out ?? '—'} out{r.tokens_estimated ? '*' : ''}
          </span>
        )}
        {tools.length > 0 && <span className="text-fg">Tools: {tools.join(', ')}</span>}
      </div>
      <Output result={r} reference={reference && !isReference && !same ? reference : null} />
    </div>
  )
}

/** The answer, with the words that differ from the reference answer (the most common one) marked. */
function Output({ result: r, reference }: { result: Result; reference: Result | null }) {
  const text = revealHidden(r.output_text ?? '')
  const parts = useMemo(() => {
    if (!reference || r.outcome !== 'ok') return null
    const ref = revealHidden(reference.output_text ?? '')
    if (text.length + ref.length > DIFF_MAX_CHARS) return null
    return diffWords(ref, text, { timeout: DIFF_TIMEOUT_MS }) ?? null
  }, [reference, r.outcome, text])
  if (r.outcome !== 'ok') return <div className="text-xs break-words text-err">{r.error ?? r.outcome}</div>
  return (
    <div className="max-h-64 overflow-y-auto text-[12.5px] leading-relaxed break-words whitespace-pre-wrap">
      {!text ? (
        <span className="text-faint italic">empty</span>
      ) : parts ? (
        parts.map((p, i) => (
          <span key={i} className={cn(p.added && 'rounded-sm bg-warn-soft text-fg', p.removed && 'text-faint line-through')} title={p.added ? 'Not in the answer it is compared with' : p.removed ? 'Only in the answer it is compared with' : undefined}>
            {p.value}
          </span>
        ))
      ) : (
        text
      )}
    </div>
  )
}
