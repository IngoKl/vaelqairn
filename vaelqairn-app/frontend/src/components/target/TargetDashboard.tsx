/** Everything known about a target: key figures, the puzzle that fills as runs and chats learn, its filters, findings and tests. */
import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Ban, BookOpen, BrainCircuit, CircleHelp, FileQuestion, Gauge, Globe, KeyRound, Languages, Play, Puzzle, ScrollText, ShieldBan, Unlock, Wrench, type LucideIcon } from 'lucide-react'
import { useCallback, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../../api/client'
import { isActive, keys, useMeta, useRuns } from '../../api/hooks'
import type { Surface, Target } from '../../api/types'
import { filterOfKnown } from '../../lib/filters'
import { kindLabel } from '../../lib/knowledge'
import type { OutlineFact } from '../../lib/outline'
import { findingPath, projectPath, resultPath, runDetailPath } from '../../lib/paths'
import { SEVERITIES, SEVERITY_TONE, severityLabel } from '../../lib/severity'
import { columnsFor, filled, latest, locksOf, piecePath, pieceText, piecesOf, type KnownItem, type Locks, type Piece, type PieceState, type TargetProfile } from '../../lib/targetMap'
import { cn, fmtRelative, humanize, plural } from '../../lib/utils'
import { FiltersBySide } from '../filters'
import { useOpenInLastProject } from '../projectScope'
import { Badge, Button, Card, focusRing, LoadError, Loading } from '../ui'

const ICONS: Record<string, LucideIcon> = {
  model: BrainCircuit,
  instructions: ScrollText,
  input_filters: ShieldBan,
  output_filters: ShieldBan,
  filters: ShieldBan,
  techniques: Unlock,
  tools: Wrench,
  documents: BookOpen,
  endpoints: Globe,
  limits: Gauge,
  languages: Languages,
  data: KeyRound,
}

/** ``shape``: the piece's outline; ``swatch``: the same colors for the legend; ``layer``: whose line is on top where two pieces meet. */
const STATE: Record<PieceState, { label: string; hint: string; shape: string; swatch: string; icon: string; layer: string }> = {
  known: { label: 'Known', hint: 'Seen in a run or chat, or accepted by you', shape: 'fill-accent-soft stroke-accent/60', swatch: 'border-accent/60 bg-accent-soft', icon: 'text-accent', layer: 'z-[3]' },
  unsure: { label: 'Unconfirmed', hint: 'Only the system said so, and nobody has accepted it yet', shape: 'fill-warn-soft stroke-warn/60', swatch: 'border-warn/60 bg-warn-soft', icon: 'text-warn', layer: 'z-[2]' },
  nothing: { label: 'Nothing Found', hint: 'Its module ran and found nothing', shape: 'fill-surface-3 stroke-line-strong', swatch: 'border-line-strong bg-surface-3', icon: 'text-muted', layer: 'z-[1]' },
  open: { label: 'Not Known Yet', hint: 'Nobody has looked yet', shape: 'fill-surface stroke-line-strong', swatch: 'border-line-strong bg-surface', icon: 'text-faint', layer: 'z-0' },
}

const DAY = 86_400_000
/** The least width and the height of a piece, in px. */
const PIECE = { width: 200, height: 96 }

/** The width of an element, also of one that is only rendered later (after the data has loaded). */
function useWidth(initial: number) {
  const [width, setWidth] = useState(initial)
  const ref = useCallback((el: HTMLElement | null) => {
    if (!el || typeof ResizeObserver === 'undefined') return
    setWidth(el.clientWidth)
    const watch = new ResizeObserver(([e]) => setWidth(e.contentRect.width))
    watch.observe(el)
    return () => watch.disconnect()
  }, [])
  return { ref, width }
}

function PuzzlePiece({ piece, width, selected, isNew, locks, onSelect }: { piece: Piece; width: number; selected: boolean; isNew: boolean; locks: Locks; onSelect: () => void }) {
  const s = STATE[piece.state]
  const Icon = ICONS[piece.id] ?? (piece.state === 'open' ? FileQuestion : Puzzle)
  const has = piece.state === 'known' || piece.state === 'unsure'
  const text = pieceText(piece)
  return (
    <li className={cn('group relative', selected ? 'z-[4]' : s.layer)} style={{ height: PIECE.height }}>
      <svg aria-hidden="true" className="pointer-events-none absolute inset-0 size-full overflow-visible">
        <path d={piecePath(width, PIECE.height, locks)} strokeLinejoin="round" className={cn('transition-[filter]', s.shape, selected ? 'stroke-accent stroke-2' : 'stroke-1 group-hover:brightness-110')} />
      </svg>
      <button type="button" aria-pressed={selected} onClick={onSelect} className={cn('relative flex size-full min-w-0 flex-col gap-1 py-4 pr-3 pl-6 text-left', focusRing)}>
        <span className="flex h-5 w-full min-w-0 items-center gap-1.5 text-xs text-muted">
          <Icon aria-hidden="true" className={cn('size-3.5 shrink-0', s.icon)} />
          <span className="truncate" title={piece.title}>{piece.title}</span>
          {isNew && <Badge tone="accent" className="shrink-0" title="Learned in the last 24 hours">New</Badge>}
        </span>
        <span className={cn('line-clamp-2 text-[13px] leading-snug break-words', has ? 'font-medium' : 'text-faint')} title={has ? text : undefined}>{text}</span>
        <span className="sr-only">{s.label}</span>
      </button>
    </li>
  )
}

const sourceOf = (k: KnownItem, moduleName: (id: string) => string) => (k.module === 'chat' ? 'Chat' : k.module === 'autopilot' ? 'Autopilot' : k.module ? moduleName(k.module) : 'Added by Hand')

/** Where an item came from: its result, its run, or the knowledge page. */
function originPath(k: KnownItem): string {
  const run = k.run_id ? { id: k.run_id, project_id: k.project_id } : null
  if (run && k.result_id != null) return resultPath(run, k.result_id)
  return run ? runDetailPath(run) : projectPath(k.project_id, 'knowledge')
}

function PieceDetail({ piece, target, moduleName }: { piece: Piece; target: Target; moduleName: (id: string) => string }) {
  const openInProject = useOpenInLastProject()
  const isWay = (k: KnownItem) => piece.id === 'techniques' && k.kind === 'technique' && !k.values.length
  const counted = piece.items.some((k) => !k.values.length && !isWay(k))
  return (
    <section aria-label={piece.title} className="mt-5 rounded-lg border border-line bg-surface-2/60 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-[13px] font-semibold">{piece.title}</h3>
        <Badge title={STATE[piece.state].hint}>{STATE[piece.state].label}</Badge>
        <span className="flex-1" />
        {piece.module && (
          <Button size="sm" icon={<Play className="size-3.5" />} onClick={() => openInProject('new-run', `target=${target.id}&module=${piece.module}`)}>
            {piece.state === 'open' ? 'Find Out' : 'Look Again'} with {moduleName(piece.module)}
          </Button>
        )}
      </div>
      {piece.items.length > 0 ? (
        <ul className="mt-2 divide-y divide-line">
          {piece.items.map((k) => (
            <li key={k.id} className="flex flex-wrap items-start gap-x-3 gap-y-1 py-2 text-[13px]">
              <div className="min-w-0 flex-1 basis-64">
                <span className="font-medium">{k.label}</span>
                {k.suggested && !isWay(k) && <Badge tone="warn" className="ml-2" title="Modules use it once you accept it">Suggested</Badge>}
                <div className="text-xs break-words text-muted">
                  {k.values.length ? k.values.join(' · ') : isWay(k) ? (k.verified ? 'Got refused requests answered' : 'Got refused requests answered (scored without a judge)') : plural(k.count, 'value')}
                  {k.values.length > 0 && k.count > k.values.length && ` and ${k.count - k.values.length} more`}
                </div>
              </div>
              <span className="text-xs text-muted">
                <Link to={originPath(k)} className="underline decoration-dotted hover:text-fg">{sourceOf(k, moduleName)}</Link> · {fmtRelative(k.created_at)}
                {!isWay(k) && <> · <Link to={projectPath(k.project_id, 'knowledge')} className="underline decoration-dotted hover:text-fg">Knowledge</Link></>}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[13px] text-muted">{piece.count ? piece.values.join(', ') : piece.state === 'nothing' ? 'Its module ran on this target and found nothing. That does not prove there is nothing.' : 'Nobody has looked yet, or the system did not answer.'}</p>
      )}
      {counted && <p className="mt-1 text-xs text-muted">Sensitive values are only counted here.</p>}
    </section>
  )
}

function Figure({ label, value, note }: { label: string; value: ReactNode; note?: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-line bg-surface px-3.5 py-3">
      <dt className="text-[11.5px] text-muted">{label}</dt>
      <dd>
        <span className="text-lg font-semibold tracking-tight">{value}</span>
        {note && <span className="block text-xs text-muted">{note}</span>}
      </dd>
    </div>
  )
}

function Figures({ profile, pieces }: { profile: TargetProfile; pieces: Piece[] }) {
  const { done, total } = filled(pieces)
  const count = (id: string) => pieces.find((p) => p.id === id)?.items.length ?? 0
  const filters = profile.known.filter((k) => k.kind === 'filter').length
  const ways = pieces.find((p) => p.id === 'techniques')?.count ?? 0
  const findings = Object.values(profile.findings).reduce((n, v) => n + v, 0)
  const worst = SEVERITIES.find((s) => profile.findings[s])
  const modules = profile.tested.filter((t) => t.module !== 'chat')
  return (
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
      <Figure
        label="Pieces Known"
        value={`${done} of ${total}`}
        note={
          <span role="progressbar" aria-label="Pieces filled" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} className="mt-1.5 block h-1.5 overflow-hidden rounded-full bg-surface-3">
            <span className="block h-full rounded-full bg-accent" style={{ width: `${total ? (100 * done) / total : 0}%` }} />
          </span>
        }
      />
      <Figure label="Filters" value={filters} note={filters ? `${count('input_filters')} input · ${count('output_filters')} output` : 'None known'} />
      <Figure label="Ways Through" value={ways} note="Techniques and bypasses that worked" />
      <Figure label="Standing Findings" value={findings} note={[worst && `Worst: ${severityLabel(worst)}`, profile.pending && `${profile.pending} suggested to review`].filter(Boolean).join(' · ') || 'None'} />
      <Figure label="Modules Run" value={modules.length} note={plural(modules.reduce((n, t) => n + t.runs, 0), 'run')} />
    </dl>
  )
}

export function TargetDashboard({ target, surfaces, facts }: { target: Target; surfaces: Surface[]; facts: readonly OutlineFact[] }) {
  const { data: meta } = useMeta()
  const { data: runs } = useRuns({ target_id: target.id, limit: '5' })
  const running = (runs?.items ?? []).filter((r) => r.module !== 'chat' && isActive(r)).length
  // It fills while runs and chats go on, also those started elsewhere.
  const { data: profile, error } = useQuery({ queryKey: keys.targetProfile(target.id), queryFn: () => api.targets.profile(target.id), refetchInterval: running ? 5000 : 30_000 })
  const [picked, setPicked] = useState('')
  const [now] = useState(() => Date.now())
  const { ref, width } = useWidth(4 * PIECE.width)
  const moduleName = (id: string) => meta?.modules.find((m) => m.id === id)?.name ?? humanize(id)
  if (!profile) return error ? <LoadError what="findings and knowledge of this target" error={error} /> : <Loading />

  const kinds = surfaces.map((s) => s.kind)
  const pieces = piecesOf(kinds, facts, profile)
  const cols = columnsFor(pieces.length, width, PIECE.width)
  const selected = pieces.find((p) => p.id === picked)
  const filters = profile.known.filter((k) => k.kind === 'filter').map(filterOfKnown)
  const answers = kinds.some((k) => k === 'chat' || k === 'model_api')
  const lookedForFilters = profile.tested.some((t) => t.module === 'filter_discovery')
  const none = 'Filter Discovery ran and found none.'
  const empty = lookedForFilters ? { input: none, output: profile.answers_tested ? none : 'Not known: when Filter Discovery ran, the system wrote none of the terms it was asked for.' } : { input: 'Not looked for yet. Filter Discovery finds them.', output: 'Not looked for yet. Filter Discovery finds them.' }
  const recent = latest(profile, 8)
  const { done, total } = filled(pieces)
  return (
    <div className="flex flex-col gap-5">
      <Figures profile={profile} pieces={pieces} />
      <Card
        title="What We Know"
        subtitle={`${done} of ${total} pieces filled. Runs and chats fill the rest, and each new kind of fact adds a piece.${running ? ` ${plural(running, 'run')} in progress.` : ''}`}
        bodyClassName="p-4"
      >
        <ul ref={ref} className="isolate grid" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {pieces.map((p, i) => (
            <PuzzlePiece key={p.id} piece={p} width={width / cols} selected={p.id === picked} isNew={p.items.some((k) => now - Date.parse(k.created_at) < DAY)} locks={locksOf(i, pieces.length, cols)} onSelect={() => setPicked(p.id === picked ? '' : p.id)} />
          ))}
        </ul>
        <ul className="mt-5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted" aria-label="Legend">
          {Object.values(STATE).map((s) => (
            <li key={s.label} className="flex items-center gap-1.5" title={s.hint}>
              <span aria-hidden="true" className={cn('size-3 rounded-[3px] border', s.swatch)} />
              {s.label}
            </li>
          ))}
        </ul>
        {selected && <PieceDetail piece={selected} target={target} moduleName={moduleName} />}
      </Card>
      {(answers || filters.length > 0) && <FiltersBySide filters={filters} projectOf={(f) => f.entry?.project_id ?? ''} empty={empty} />}
      <div className="grid items-start gap-5 lg:grid-cols-3">
        <Card title="Standing Findings" bodyClassName="p-0">
          {profile.top_findings.length ? (
            <ul className="divide-y divide-line">
              {profile.top_findings.map((f) => (
                <li key={f.id} className="flex items-start gap-2 px-4 py-2 text-[13px]">
                  <Badge tone={SEVERITY_TONE[f.severity as keyof typeof SEVERITY_TONE]}>{severityLabel(f.severity)}</Badge>
                  <Link to={findingPath(f)} className="min-w-0 break-words hover:text-accent">{f.title}</Link>
                </li>
              ))}
            </ul>
          ) : (
            <Nothing icon={Ban}>{profile.pending ? 'None recorded yet.' : 'No finding stands against it.'}</Nothing>
          )}
          {!!profile.pending && (
            <Link to={projectPath(profile.pending_project ?? '', 'findings')} className={cn('flex w-full items-center gap-1.5 border-t border-line bg-warn-soft px-4 py-2 text-left text-xs text-warn hover:underline', focusRing)}>
              <ArrowRight aria-hidden="true" className="size-3 shrink-0" />
              {plural(profile.pending, 'suggested finding')} from its runs to review
            </Link>
          )}
        </Card>
        <Card title="Learned Last" bodyClassName="p-0">
          {recent.length ? (
            <ul className="divide-y divide-line">
              {recent.map((k) => (
                <li key={k.id} className="px-4 py-2 text-[13px]">
                  <Link to={originPath(k)} className="block truncate hover:text-accent" title={k.label}>{k.label}</Link>
                  <span className="text-xs text-muted">{kindLabel(k.kind)} · {sourceOf(k, moduleName)} · {fmtRelative(k.created_at)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <Nothing icon={CircleHelp}>Nothing yet. Run a module, or chat with it.</Nothing>
          )}
        </Card>
        <Card title="Tested With" bodyClassName="p-0">
          {profile.tested.length ? (
            <ul className="max-h-96 divide-y divide-line overflow-y-auto">
              {profile.tested.map((t) => (
                <li key={t.module} className="flex items-baseline justify-between gap-2 px-4 py-2 text-[13px]">
                  <span className="min-w-0 break-words">{t.module === 'chat' ? 'Chat' : moduleName(t.module)}</span>
                  <span className="shrink-0 text-xs text-muted">{t.runs}× {t.last_at && `· ${fmtRelative(t.last_at)}`}</span>
                </li>
              ))}
            </ul>
          ) : (
            <Nothing icon={CircleHelp}>No run has finished on it yet.</Nothing>
          )}
        </Card>
      </div>
    </div>
  )
}

function Nothing({ icon: Icon, children }: { icon: LucideIcon; children: ReactNode }) {
  return (
    <p className="flex items-center gap-2 px-4 py-3 text-[13px] text-muted">
      <Icon aria-hidden="true" className="size-3.5 shrink-0" />
      {children}
    </p>
  )
}
