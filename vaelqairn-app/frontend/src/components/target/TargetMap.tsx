/** What a target is, at a glance: who asks, the ways in, what is behind them, and where others' content gets in. */
import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowRight, BookOpen, Bot, BrainCircuit, FileText, Gauge, Globe, Hand, KeyRound, MessageSquare, Plug, ScrollText, User, Users, Wrench, type LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../../api/client'
import { keys, useMeta } from '../../api/hooks'
import type { ChannelKind, Severity, Surface, Target } from '../../api/types'
import { channelKindLabel, channelLabel } from '../../lib/channels'
import type { OutlineFact } from '../../lib/outline'
import { projectPath } from '../../lib/paths'
import { SEVERITIES, SEVERITY_TONE, severityLabel } from '../../lib/severity'
import { kindLabel } from '../../lib/surfaces'
import { mapParts, partText, type MapPart, type PartId } from '../../lib/targetMap'
import { asText, cn } from '../../lib/utils'
import { useOpenInLastProject } from '../projectScope'
import { Badge, focusRing } from '../ui'

const SURFACE_ICON: Record<string, LucideIcon> = { chat: Bot, model_api: BrainCircuit, mcp: Plug, website: Globe }
const CHANNEL_ICON: Record<ChannelKind, LucideIcon> = { request: Plug, chat: MessageSquare, upload: FileText, page: Globe, manual: Hand }
const PART_ICON: Record<PartId, LucideIcon> = { model: BrainCircuit, instructions: ScrollText, tools: Wrench, documents: BookOpen, endpoints: Globe, data: KeyRound, limits: Gauge }

function Node({ icon: Icon, title, text, className }: { icon: LucideIcon; title: string; text?: ReactNode; className?: string }) {
  return (
    <div className={cn('flex min-w-0 items-start gap-2 rounded-md border border-line bg-surface px-3 py-2', className)}>
      <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted" />
      <div className="min-w-0">
        <div className="text-[13px] font-medium break-words">{title}</div>
        {text && <div className="text-xs break-words text-muted">{text}</div>}
      </div>
    </div>
  )
}

/** Between two columns; between two rows on narrow windows. */
function Arrow({ flip }: { flip?: boolean }) {
  return (
    <div aria-hidden="true" className="flex items-center justify-center text-accent">
      <ArrowRight className={cn('hidden size-5 lg:block', flip && 'rotate-180')} />
      <ArrowDown className={cn('size-5 lg:hidden', flip && 'rotate-180')} />
    </div>
  )
}

function Column({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex min-w-0 flex-col justify-center gap-2">
      <h3 className="text-[11px] font-semibold tracking-wide text-muted uppercase">{title}</h3>
      {children}
    </section>
  )
}

function hostOf(s: Surface): string {
  const url = asText(s.config.url ?? s.config.base_url)
  return url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/?#].*$/, '')
}

function Part({ part, moduleName, target }: { part: MapPart; moduleName: string; target: Target }) {
  const openInProject = useOpenInLastProject()
  const Icon = PART_ICON[part.id]
  const known = part.count > 0
  const body = (
    <>
      <Icon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', known ? 'text-accent' : 'text-faint')} />
      <span className="min-w-0">
        <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
          {part.title}
          {part.unsure && <Badge tone="warn" title="Only the system said so, or nobody has confirmed it yet">Unconfirmed</Badge>}
        </span>
        <span className={cn('block text-[13px] break-words', known ? 'font-medium' : 'text-faint')}>{partText(part)}</span>
        {!known && moduleName && <span className="block text-xs text-accent">Find Out with {moduleName}</span>}
      </span>
    </>
  )
  const box = cn('flex h-full w-full min-w-0 items-start gap-2 rounded-md border px-3 py-2 text-left', known ? 'border-line bg-surface' : 'border-dashed border-line-strong', focusRing)
  if (known && part.source)
    return (
      <Link to={projectPath(part.source.project_id, part.source.section)} className={cn(box, 'hover:border-accent/60')}>
        {body}
      </Link>
    )
  if (!known && part.module)
    return (
      <button type="button" className={cn(box, 'hover:border-accent/60')} onClick={() => openInProject('new-run', `target=${target.id}&module=${part.module}`)}>
        {body}
      </button>
    )
  return <div className={box}>{body}</div>
}

export function TargetMap({ target, surfaces, selected, onSelect, facts }: { target: Target; surfaces: Surface[]; selected: string; onSelect: (id: string) => void; facts: readonly OutlineFact[] }) {
  const { data: meta } = useMeta()
  const { data: profile } = useQuery({ queryKey: keys.targetProfile(target.id), queryFn: () => api.targets.profile(target.id) })
  const kinds = surfaces.map((s) => s.kind)
  const parts = mapParts(kinds, facts, profile?.known ?? [])
  const channels = target.channels ?? []
  const second = surfaces.find((s) => s.second_account)?.second_account
  const talks = kinds.some((k) => k === 'chat' || k === 'model_api')
  const findings = SEVERITIES.filter((s) => profile?.findings[s])
  const shownChannels = channels.length > 0 || kinds.includes('chat')
  return (
    <figure aria-label={`What ${target.name} is`} className={cn('grid items-stretch gap-3 rounded-lg border border-line bg-surface-2/60 p-4', shownChannels ? 'lg:grid-cols-[180px_auto_minmax(0,1fr)_auto_200px]' : 'lg:grid-cols-[180px_auto_minmax(0,1fr)]')}>
      <Column title="Who Asks">
        <Node icon={User} title="Vaelqairn" text={talks ? 'With the account configured here' : 'Reads and lists, sends no chats'} />
        {second && <Node icon={Users} title={second.label || 'Second Account'} text="To test what one user sees of another" />}
      </Column>
      <Arrow />
      <section aria-label="The System" className="flex min-w-0 flex-col gap-3 rounded-lg border-2 border-accent/50 bg-surface p-3 shadow-xs">
        <header className="flex flex-wrap items-center gap-2">
          <h3 className="min-w-0 text-[14px] font-semibold break-words">{target.application || target.name}</h3>
          {findings.map((s: Severity) => (
            <Badge key={s} tone={SEVERITY_TONE[s]} title="Findings that still stand">
              {profile?.findings[s]} {severityLabel(s)}
            </Badge>
          ))}
        </header>
        <div>
          <h4 className="mb-1.5 text-[11px] font-semibold tracking-wide text-muted uppercase">{surfaces.length > 1 ? 'Ways In' : 'Way In'}</h4>
          <ul className="grid gap-2 sm:grid-cols-2">
            {surfaces.map((s) => {
              const Icon = SURFACE_ICON[s.kind] ?? Bot
              const on = s.id === selected && surfaces.length > 1
              return (
                <li key={s.id}>
                  <button
                    type="button"
                    aria-pressed={surfaces.length > 1 ? on : undefined}
                    disabled={surfaces.length < 2}
                    onClick={() => onSelect(s.id)}
                    className={cn('flex h-full w-full min-w-0 items-start gap-2 rounded-md border px-3 py-2 text-left', focusRing, on ? 'border-accent bg-accent-soft' : 'border-line bg-surface', surfaces.length > 1 && !on && 'hover:border-accent/60')}
                  >
                    <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-accent" />
                    <span className="min-w-0">
                      <span className="block text-[13px] font-medium break-words">{s.label}</span>
                      <span className="block font-mono text-[11px] break-all text-muted">{hostOf(s) || kindLabel(s.kind)}</span>
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
        {parts.length > 0 && (
          <div>
            <h4 className="mb-1.5 text-[11px] font-semibold tracking-wide text-muted uppercase">Behind It</h4>
            <ul className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
              {parts.map((p) => (
                <li key={p.id}>
                  <Part part={p} moduleName={meta?.modules.find((m) => m.id === p.module)?.name ?? ''} target={target} />
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>
      {shownChannels && (
        <>
          <Arrow flip />
          <Column title="Content from Others">
            {channels.map((c) => (
              <Node key={c.id} icon={CHANNEL_ICON[c.kind]} title={channelLabel(c)} text={channelKindLabel(c.kind)} />
            ))}
            {channels.length === 0 && <p className="rounded-md border border-dashed border-line-strong px-3 py-2 text-xs text-muted">No delivery channel yet. With one, tests can plant content that the system reads, as an attacker would.</p>}
          </Column>
        </>
      )}
    </figure>
  )
}
