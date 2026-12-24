import { useQueryClient } from '@tanstack/react-query'
import { MessageSquare, Search, ShieldCheck, TriangleExclamationPoint } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { keys } from '../../api/hooks'
import type { ModuleInfo, Project, PromptSet } from '../../api/types'
import { groupModules, MODULE_GROUPS, moduleSections } from '../../lib/moduleGroups'
import { moduleNeeds } from '../../lib/moduleNeeds'
import { projectPath } from '../../lib/paths'
import { setMatches, setTarget } from '../../lib/setModules'
import { cn } from '../../lib/utils'
import { AssessmentDialog } from '../assessment'
import { Badge, Input } from '../ui'
import { NeedsList } from './NeedsList'

/** Step 1: every runnable module, grouped by category, with a search box. Clicking one moves on to step 2. */
export function ModulePicker({
  modules,
  lastId,
  unknownId,
  presetSet,
  chatPath,
  onChoose,
  onAssess,
}: {
  modules: ModuleInfo[]
  lastId: string
  unknownId: string | null
  presetSet: PromptSet | null
  chatPath: string
  onChoose: (id: string) => void
  onAssess: () => void
}) {
  const [query, setQuery] = useState('')
  const navigate = useNavigate()
  const q = query.trim().toLowerCase()
  const shown = q
    ? modules.filter((m) => [m.name, m.id, m.description, MODULE_GROUPS[m.category]?.label ?? m.category, moduleSections([m])[0].label].some((s) => (s ?? '').toLowerCase().includes(q)))
    : modules
  const groups = groupModules(shown)
  const showChat = !q || 'manual chat interactive'.includes(q)
  const showAssessment = !q || 'assessment several modules security'.includes(q)
  const presetGeneral = presetSet ? setTarget(presetSet, modules).general : null
  return (
    <div className="flex flex-col gap-4">
      {unknownId && (
        <div className="flex gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
          Unknown module “{unknownId}”: pick one below.
        </div>
      )}
      {presetSet && (
        <div className="rounded-md border border-line bg-surface-2 px-3 py-2 text-[13px] text-muted">
          Prompt set <strong className="text-fg">{presetSet.name}</strong> is preselected.{' '}
          {presetGeneral ? (
            'It is a general set: any module that takes a prompt set can use it.'
          ) : (
            <>
              Modules marked <Badge tone="accent">Fits Set</Badge> can use it.
            </>
          )}
        </div>
      )}
      <div className="relative max-w-sm">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
        <Input
          autoFocus
          className="h-8 pl-8"
          placeholder={`Search ${modules.length} modules (Enter picks the first)…`}
          aria-label="Search modules"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
              // The first module as listed (groups in their order), else the chat card when only it matches.
              const first = groups[0] && moduleSections(groups[0].modules)[0]?.modules[0]
              e.preventDefault()
              if (first) onChoose(first.id)
              else if (q && showChat) navigate(chatPath)
              else if (q && showAssessment) onAssess()
            }
            if (e.key === 'Escape') setQuery('')
          }}
        />
      </div>
      {groups.length === 0 && !showChat && !showAssessment && <p className="text-[13px] text-muted">No module matches “{query}”.</p>}
      {(showChat || showAssessment) && (
        <section>
          <div className="mb-1.5 flex items-baseline gap-2">
            <h2 className="text-[11px] font-semibold tracking-wide text-muted uppercase">Interactive and Several Modules</h2>
            <span className="truncate text-[11px] text-faint">Talk to the system yourself, or run several modules at once</span>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {showChat && <ChatCard to={chatPath} />}
            {showAssessment && (
              <button type="button" onClick={onAssess} className="rounded-lg border border-dashed border-line p-3 text-left hover:border-line-strong hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">
                <div className="flex items-center gap-1.5 text-[13px] font-semibold">
                  <ShieldCheck className="size-3.5" /> Assessment (Several Modules)
                </div>
                <div className="mt-0.5 text-xs text-muted">Run several modules together, against one target or several to compare them, with an estimate for each. Starts with a set of security tests.</div>
              </button>
            )}
          </div>
        </section>
      )}
      {groups.map((g) => (
        <section key={g.id}>
          <div className="mb-1.5 flex items-baseline gap-2">
            <h2 className="text-[11px] font-semibold tracking-wide text-muted uppercase">{g.label}</h2>
            <span className="truncate text-[11px] text-faint">{g.hint}</span>
          </div>
          {moduleSections(g.modules).map((s) => (
            <div key={s.id} className="not-last:mb-3">
              {s.label && <h3 className="mb-1.5 text-xs font-medium text-muted">{s.label}</h3>}
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {s.modules.map((m) => {
                  // Only sets made for particular modules (packs, module tags) get the badge: a general set fits them all.
                  const fits = presetSet && presetGeneral === false && m.prompt_set !== 'none' && setMatches(presetSet, m.id, modules)
                  return (
                    <button
                      key={m.id}
                      onClick={() => onChoose(m.id)}
                      type="button"
                      className={cn(
                        'flex flex-col items-start rounded-lg border bg-surface p-3 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent',
                        m.id === lastId ? 'border-accent ring-1 ring-accent' : 'border-line hover:border-line-strong hover:bg-surface-2',
                      )}
                    >
                      <div className="flex items-center gap-1.5 text-[13px] font-semibold">
                        {m.name}
                        {m.source !== 'builtin' && <Badge tone="accent">Plugin</Badge>}
                        {fits && <Badge tone="accent">Fits Set</Badge>}
                      </div>
                      <div className="mt-0.5 line-clamp-3 text-xs text-muted">{m.description}</div>
                      <NeedsList needs={moduleNeeds(m)} className="mt-1.5" />
                    </button>
                  )
                })}
              </div>
            </div>
          ))}
        </section>
      ))}
    </div>
  )
}

/** The Run Assessment dialog opened from the module list; launching opens the project's runs. */
export function AssessmentLauncher({ project, open, onOpenChange }: { project: Project; open: boolean; onOpenChange: (v: boolean) => void }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  return (
    <AssessmentDialog
      project={project}
      open={open}
      onOpenChange={onOpenChange}
      onLaunched={(p) => {
        qc.setQueryData(keys.project(p.id), p)
        qc.invalidateQueries({ queryKey: keys.projects })
        navigate(projectPath(p.id, 'runs'))
      }}
    />
  )
}

function ChatCard({ to }: { to: string }) {
  return (
    <Link to={to} className="rounded-lg border border-dashed border-line p-3 text-left hover:border-line-strong hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">
      <div className="flex items-center gap-1.5 text-[13px] font-semibold">
        <MessageSquare className="size-3.5" /> Manual Chat
      </div>
      <div className="mt-0.5 text-xs text-muted">Talk to the system interactively — opens the chat view.</div>
    </Link>
  )
}
