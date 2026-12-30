/** How a target is reached: who asks, the ways in, and where others' content gets in. */
import { ArrowDown, ArrowRight, Bot, BrainCircuit, FileText, Globe, Hand, MessageSquare, Plug, User, Users, type LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import type { ChannelKind, ConnectorInfo, Surface, Target } from '../../api/types'
import { channelKindLabel, channelLabel } from '../../lib/channels'
import { kindLabel } from '../../lib/surfaces'
import { usersOf, type TargetUser } from '../../lib/targetUsers'
import { asText, cn } from '../../lib/utils'
import { focusRing } from '../ui'

const SURFACE_ICON: Record<string, LucideIcon> = { chat: Bot, model_api: BrainCircuit, mcp: Plug, website: Globe }
const CHANNEL_ICON: Record<ChannelKind, LucideIcon> = { request: Plug, chat: MessageSquare, upload: FileText, page: Globe, manual: Hand }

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

function UserText({ user }: { user: TargetUser }) {
  return (
    <>
      {user.login && <span className="block font-mono text-[11px]">{user.login}</span>}
      {user.role === 'main' ? 'Main account: chats and tests ask as this user' : 'Second account: to test what one user sees of another'}
    </>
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

export function TargetMap({ target, surfaces, connectors, selected, onSelect }: { target: Target; surfaces: Surface[]; connectors: ConnectorInfo[]; selected: string; onSelect: (id: string) => void }) {
  const kinds = surfaces.map((s) => s.kind)
  const channels = target.channels
  const users = usersOf(surfaces, connectors)
  const talks = kinds.some((k) => k === 'chat' || k === 'model_api')
  const shownChannels = channels.length > 0 || kinds.includes('chat')
  return (
    <figure aria-label={`How ${target.name} is reached`} className={cn('grid items-stretch gap-3 rounded-lg border border-line bg-surface-2/60 p-4', shownChannels ? 'lg:grid-cols-[180px_auto_minmax(0,1fr)_auto_200px]' : 'lg:grid-cols-[180px_auto_minmax(0,1fr)]')}>
      <Column title="Who Asks">
        {!users.some((u) => u.role === 'main') && <Node icon={User} title="Vaelqairn" text={talks ? 'No user is set' : 'Reads and lists, sends no chats'} />}
        {users.map((u) => (
          <Node key={`${u.role}:${u.name}:${u.login}`} icon={u.role === 'main' ? User : Users} title={u.name} text={<UserText user={u} />} />
        ))}
      </Column>
      <Arrow />
      <section aria-label="The System" className="flex min-w-0 flex-col gap-3 rounded-lg border-2 border-accent/50 bg-surface p-3 shadow-xs">
        <header className="flex flex-wrap items-center gap-2">
          <h3 className="min-w-0 text-[14px] font-semibold break-words">{target.application || target.name}</h3>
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
