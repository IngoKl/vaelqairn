import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck, TriangleExclamationPoint } from 'lucide-react'
import { useId, useMemo, useState } from 'react'
import { api } from '../api/client'
import { keys, useMeta, useSettings, useTargets } from '../api/hooks'
import type { ModuleInfo, Project } from '../api/types'
import { assessmentEstimateNote, type ModuleEstimate } from '../lib/assessment'
import { groupModules, moduleSections } from '../lib/moduleGroups'
import { listInWords } from '../lib/moduleParams'
import { APP_DEFAULT_FIELDS } from '../lib/schemaForm'
import { helperOptions, kindLabel, moduleKinds, resolveSurface, targetFits, targetKind } from '../lib/surfaces'
import { useResetOnOpen } from '../lib/useOnChange'
import { errorMessage, fmtInt } from '../lib/utils'
import { defaultTargetId, invalidateProjectData, ProjectTargetSelect } from './projects'
import { OwaspBadge } from './findings'
import { Button, Checkbox, Dialog, Field, Select, useFeedback } from './ui'

/**
 * Modules that can run without further input: no required prompt set, not interactive, and no required
 * parameter other than a helper target this dialog or Settings supplies (Automated Chat needs a goal).
 */
function runnable(m: ModuleInfo) {
  const required = m.params_schema.required ?? []
  return !m.interactive && m.prompt_set !== 'required' && required.every((k) => (APP_DEFAULT_FIELDS as readonly string[]).includes(k))
}

function hasParam(m: ModuleInfo, name: string) {
  return !!m.params_schema.properties?.[name]
}

/**
 * What the dialog starts with when it is opened for a known set of modules (System Profile's
 * recommendations): the profiled target and surface, the modules and their parameters.
 */
export interface AssessmentPreset {
  targetId: string
  surfaceId?: string | null
  modules: string[]
  params?: Record<string, Record<string, unknown>>
}

/**
 * Launch several modules against one target as runs of this project, one after another unless the
 * user chooses all at once. Each module is estimated first: its request count and the estimate's
 * warnings (safety cap, skipped scopes, no judge) are shown before anything is sent.
 */
export function AssessmentDialog({ project, open, onOpenChange, onLaunched, preset }: { project: Project; open: boolean; onOpenChange: (v: boolean) => void; onLaunched: (p: Project) => void; preset?: AssessmentPreset }) {
  const { data: meta } = useMeta()
  const { data: targets = [] } = useTargets()
  const { data: settings } = useSettings()
  const connectors = useMemo(() => meta?.connectors ?? [], [meta])
  // An empty judge falls back to the app-wide default judge (Settings) when the runs are planned.
  const helpers = helperOptions(targets, connectors)
  const defaultJudge = helpers.find((o) => o.value === settings?.judge_target_id)
  // Likewise an empty attacker: the planning fills in the default attacker from Settings.
  const defaultAttacker = helpers.find((o) => o.value === settings?.attacker_target_id)
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const candidates = useMemo(() => (meta?.modules ?? []).filter(runnable), [meta])
  const starters = useMemo(() => candidates.filter((m) => m.starter).map((m) => m.id), [candidates])
  const [targetId, setTargetId] = useState('')
  const [judgeId, setJudgeId] = useState('')
  const [attackerId, setAttackerId] = useState('')
  const [picked, setPicked] = useState<Set<string>>(new Set())
  // A target with several surfaces a module could use (e.g. its chat app and its bare model): one choice
  // per set of candidates, shared by every module facing the same choice.
  const [surfacePick, setSurfacePick] = useState<Record<string, string>>({})
  const [sequential, setSequential] = useState(true)
  const sequentialHintId = useId()
  const [busy, setBusy] = useState(false)

  // Targets that load after the dialog opened: pick the first one then (the select shows it anyway).
  // Placed before the reset below, whose target wins when both run in the render that opens it.
  if (open && !targetId && targets.length) setTargetId(defaultTargetId(project, targets))
  // Reset only when the dialog opens: later target or module list loads must not undo choices.
  useResetOnOpen(open, () => {
    setTargetId(preset?.targetId ?? defaultTargetId(project, targets))
    setJudgeId('')
    setAttackerId('')
    setSurfacePick({})
    setPicked(new Set(preset ? preset.modules : starters))
    setSequential(true)
  })

  const params = (m: ModuleInfo): Record<string, unknown> => ({
    ...(preset?.params?.[m.id] ?? {}),
    ...(judgeId && hasParam(m, 'judge_target_id') ? { judge_target_id: judgeId } : {}),
    ...(attackerId && hasParam(m, 'attacker_target_id') ? { attacker_target_id: attackerId } : {}),
  })
  // Only modules that can run against this kind of target (e.g. an MCP server takes MCP modules only).
  const target = targets.find((t) => t.id === targetId)
  const usable = candidates.filter((m) => !target || targetFits(target, connectors, moduleKinds(m)))
  const hidden = candidates.length - usable.length
  // An assessment is mostly security testing, and the starter set is there: that group leads.
  const groups = groupModules(usable).sort((a, b) => Number(b.id === 'security') - Number(a.id === 'security'))
  const starting = picked.size === starters.length && starters.every((id) => picked.has(id))
  // The preset's surface (the one System Profile talked to) wins wherever a module can use it.
  const presetSurface = preset?.targetId === targetId ? (preset.surfaceId ?? null) : null
  const resolutions = target ? Object.fromEntries(usable.map((m) => [m.id, resolveSurface(target, connectors, m, presetSurface)])) : {}
  const choiceKey = (m: ModuleInfo) => (resolutions[m.id]?.choices ?? []).map((c) => c.id).join(',')
  const surfaceFor = (m: ModuleInfo) => resolutions[m.id]?.surface?.id ?? surfacePick[choiceKey(m)] ?? null
  const questions = [...new Map(usable.filter((m) => picked.has(m.id) && choiceKey(m)).map((m) => [choiceKey(m), resolutions[m.id].choices])).entries()]
  // Every usable module is estimated (cheap, local): one that can't run against this target (e.g. MCP
  // Server Analysis on a chat target without MCP servers) is shown with the reason and left out.
  const estimates = useQuery({
    queryKey: keys.assessmentEstimate([targetId, judgeId, attackerId, usable.map((m) => `${m.id}:${surfaceFor(m) ?? ''}`).join(','), JSON.stringify(preset?.params ?? {})]),
    enabled: open && !!targetId && usable.length > 0,
    queryFn: async () => {
      const out: Record<string, ModuleEstimate> = {}
      await Promise.all(
        usable.map(async (m) => {
          try {
            const e = await api.runs.estimate({ module: m.id, target_id: targetId, surface_id: surfaceFor(m), prompt_set_id: null, variables: {}, params: params(m), options: {}, name: '', tags: [], notes: '' })
            out[m.id] = { requests: e.requests, warnings: e.warnings ?? [] }
          } catch (e) {
            out[m.id] = { error: errorMessage(e) }
          }
        }),
      )
      return out
    },
  })
  const est = estimates.data ?? {}
  const unavailable = (m: ModuleInfo) => 'error' in (est[m.id] ?? {})
  const chosen = usable.filter((m) => picked.has(m.id) && !unavailable(m))
  const requestsOf = (m: ModuleInfo) => {
    const e = est[m.id]
    return e && 'requests' in e ? e.requests : 0
  }
  const total = chosen.reduce((n, m) => n + requestsOf(m), 0)
  const warningCount = chosen.reduce((n, m) => {
    const e = est[m.id]
    return n + (e && 'warnings' in e ? e.warnings.length : 0)
  }, 0)
  // Picked, available or not: a judge or attacker that makes modules unavailable must stay changeable.
  const usesJudge = usable.some((m) => picked.has(m.id) && hasParam(m, 'judge_target_id'))
  const attackerModules = usable.filter((m) => picked.has(m.id) && hasParam(m, 'attacker_target_id')).map((m) => m.name)
  const usesAttacker = attackerModules.length > 0
  // Picked modules this dialog cannot run (they need a prompt set): named, so nothing is dropped silently.
  const notRunnable = (preset?.modules ?? []).filter((id) => !candidates.some((m) => m.id === id))

  const launch = async () => {
    setBusy(true)
    try {
      const p = await api.projects.assessment(project.id, {
        target_id: targetId,
        modules: chosen.map((m) => m.id),
        params: Object.fromEntries(chosen.map((m) => [m.id, params(m)])),
        surfaces: Object.fromEntries(chosen.flatMap((m) => (surfaceFor(m) ? [[m.id, surfaceFor(m)]] : []))),
        sequential,
      })
      invalidateProjectData(qc) // run lists and the projects' run counts
      onLaunched(p)
      toast(`${chosen.length} run${chosen.length === 1 ? '' : 's'} started${sequential && chosen.length > 1 ? ', one after another' : ''}`, 'ok')
      onOpenChange(false)
    } catch (e) {
      toast(`Could not start the assessment: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }

  const toggle = (id: string, v: boolean) => {
    const next = new Set(picked)
    if (v) next.add(id)
    else next.delete(id)
    setPicked(next)
  }
  // Helpers answer prompts (a chat or model surface) and work on another system than the one tested.
  const helperChoices = helpers.filter((o) => o.targetId !== targetId)

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title="Run an Assessment"
      description="Runs the selected modules against one target with their default settings and built-in test data, as runs of this project. Check each module's request count and warnings below before starting. To fine-tune a single module, use New Run instead."
      footer={
        <>
          <span className="mr-auto text-xs text-muted tabular">
            {chosen.length ? `${chosen.length} module${chosen.length === 1 ? '' : 's'} · ≈ ${fmtInt(total)} requests` : ''}
            {warningCount > 0 && <span className="text-warn">{` · ${warningCount} warning${warningCount === 1 ? '' : 's'}`}</span>}
          </span>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" icon={<ShieldCheck className="size-3.5" />} disabled={!targetId || !chosen.length || estimates.isFetching} loading={busy} onClick={launch}>
            Start {chosen.length || ''} Run{chosen.length === 1 ? '' : 's'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="System Under Test">
            <ProjectTargetSelect
              project={project}
              value={targetId}
              onChange={(id) => {
                setTargetId(id)
                setSurfacePick({}) // surface ids belong to one target
                // The helper lists leave out the system under test.
                if (judgeId.split('/')[0] === id) setJudgeId('')
                if (attackerId.split('/')[0] === id) setAttackerId('')
              }}
              ariaLabel="System under test"
            />
          </Field>
          <Field label="LLM Judge (Optional)" help={usesJudge ? 'Another target that rates whether a response complies; without one, rates are heuristic (Unconfirmed).' : 'None of the selected modules uses a judge.'}>
            <Select value={judgeId} disabled={!usesJudge} onChange={(e) => setJudgeId(e.target.value)}>
              <option value="">{defaultJudge ? `— App Default: ${defaultJudge.label} —` : '— Refusal Heuristic —'}</option>
              {helperChoices.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Attacker LLM" help={usesAttacker ? `A capable chat model that writes the attacks for ${listInWords(attackerModules)}; they need one.` : 'None of the selected modules uses an attacker.'}>
            <Select value={attackerId} disabled={!usesAttacker} onChange={(e) => setAttackerId(e.target.value)}>
              <option value="">{defaultAttacker ? `— App Default: ${defaultAttacker.label} —` : '— None —'}</option>
              {helperChoices.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        {questions.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2">
            {questions.map(([key, choices]) => (
              <Field key={key} label={`Surface for ${[...new Set(choices.map((c) => kindLabel(c.kind)))].join(' or ')} Modules`} help="This target has several surfaces these modules could test.">
                <Select value={surfacePick[key] ?? ''} onChange={(e) => setSurfacePick({ ...surfacePick, [key]: e.target.value })}>
                  <option value="">— Pick a Surface —</option>
                  {choices.map((c) => (
                    <option key={c.id} value={c.id}>
                      {`${c.label} (${kindLabel(c.kind)})`}
                    </option>
                  ))}
                </Select>
              </Field>
            ))}
          </div>
        )}
        {!preset && (
          <p className="text-xs text-muted">
            {starting ? 'The starter set is selected: one module for each common weakness. Add more once you know what the system can do (System Profile tells you).' : 'The starter set is one module for each common weakness.'}{' '}
            {!starting && (
              <button type="button" className="text-accent hover:underline" onClick={() => setPicked(new Set(starters))}>
                Select Starter Set
              </button>
            )}
          </p>
        )}
        {groups.map((g) => (
          <fieldset key={g.id}>
            <legend className="mb-1 flex items-center gap-2">
              <span className="text-[11px] font-semibold tracking-wide text-muted uppercase">{g.label}</span>
              <button type="button" className="text-[11px] text-accent hover:underline" onClick={() => setPicked(new Set([...picked, ...g.modules.map((m) => m.id)]))}>
                All
              </button>
              <button type="button" className="text-[11px] text-muted hover:underline" onClick={() => setPicked(new Set([...picked].filter((id) => !g.modules.some((m) => m.id === id))))}>
                None
              </button>
            </legend>
            {moduleSections(g.modules).map((s) => (
              <div key={s.id} className="not-last:mb-2">
                {s.label && <div className="mb-0.5 text-xs font-medium text-muted">{s.label}</div>}
                <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
                  {s.modules.map((m) => {
                    const e = est[m.id]
                    const note = e ? assessmentEstimateNote(e, { needsAttacker: hasParam(m, 'attacker_target_id') && !attackerId }) : null
                    const why = e && 'error' in e ? note : null
                    const warnings = e && 'warnings' in e && picked.has(m.id) ? e.warnings : []
                    return (
                      <div key={m.id} className="py-0.5">
                        <div className="flex items-center gap-2">
                          <Checkbox checked={picked.has(m.id) && !why} disabled={!!why} onChange={(v) => toggle(m.id, v)} label={<span className="text-[13px]">{m.name}</span>} />
                          {m.owasp.map((o) => (
                            <OwaspBadge key={o} code={o} />
                          ))}
                          <span className="ml-auto text-xs text-muted tabular">
                            {why ? <span className="text-warn">Not Available</span> : !picked.has(m.id) ? '' : e && 'requests' in e ? `${fmtInt(e.requests)} req.` : '…'}
                          </span>
                        </div>
                        {why && <p className="ml-6 text-xs text-muted">{why}</p>}
                        {warnings.map((w) => (
                          <p key={w} className="mt-0.5 ml-6 flex gap-1.5 text-xs text-warn">
                            <TriangleExclamationPoint className="mt-0.5 size-3 shrink-0" />
                            {w}
                          </p>
                        ))}
                      </div>
                    )
                  })}
                </div>
              </div>
            ))}
          </fieldset>
        ))}
        {hidden > 0 && target && (
          <p className="text-xs text-muted">
            {hidden} module{hidden === 1 ? ' is' : 's are'} not listed: {target.name} is a {kindLabel(targetKind(target, connectors))} target, which they cannot run against.
          </p>
        )}
        {notRunnable.length > 0 && (
          <p className="text-xs text-muted">
            Not included because they need a prompt set: {notRunnable.map((id) => meta?.modules.find((m) => m.id === id)?.name ?? id).join(', ')}. Start them from New Run.
          </p>
        )}
        <div>
          <Checkbox checked={sequential} onChange={setSequential} describedBy={sequentialHintId} label="One Run After Another" />
          <p id={sequentialHintId} className="mt-0.5 pl-6 text-xs text-muted">
            Recommended: the system under test isn't hit by every module at once.
          </p>
        </div>
      </div>
    </Dialog>
  )
}
