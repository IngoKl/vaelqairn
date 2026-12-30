import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck, TriangleExclamationPoint } from 'lucide-react'
import { useId, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api } from '../api/client'
import { keys, useMeta, useSettings, useTargets, useHelperModels, invalidateRuns } from '../api/hooks'
import type { Depth, ModuleInfo, Project, Target } from '../api/types'
import { assessmentCostNote, assessmentEstimateNote, attackerHelp, targetTotals, type ModuleEstimate } from '../lib/assessment'
import { DEPTH_HELP, DEPTH_LABEL, isDepth, withDepth } from '../lib/depth'
import { groupModules, moduleSections } from '../lib/moduleGroups'
import { listInWords } from '../lib/moduleParams'
import { optionText } from '../lib/helperModels'
import { APP_DEFAULT_FIELDS } from '../lib/schemaForm'
import { helperOptions, kindLabel, moduleKinds, resolveSurface, targetFits, targetKind } from '../lib/surfaces'
import { newestGroupId } from '../lib/targetMatrix'
import { projectPath } from '../lib/paths'
import { useResetOnOpen } from '../lib/useOnChange'
import { errorMessage, fmtInt, fmtSeconds } from '../lib/utils'
import { defaultTargetId, ProjectTargetSelect } from './projects'
import { SavedSets, type LoadedSet } from './assessmentSets'
import { OwaspBadge } from './findings'
import { Button, Checkbox, Dialog, Field, Select, Th, useFeedback } from './ui'

/**
 * Modules that can run without further input: no required prompt set, not interactive, and no required
 * parameter other than a helper model this dialog or Settings supplies (Automated Chat needs a goal).
 */
function runnable(m: ModuleInfo, set?: LoadedSet | null) {
  const given = [...(APP_DEFAULT_FIELDS as readonly string[]), ...Object.keys(set?.params[m.id] ?? {})]
  return !m.interactive && !m.tests_helper && (m.prompt_set !== 'required' || !!set?.prompt_sets[m.id]) && (m.params_schema.required ?? []).every((k) => given.includes(k))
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

/** As many as the comparison table stays readable with (the server refuses more). */
const MAX_TARGETS = 8

/**
 * Launch several modules against one target, or several to compare them, as runs of this project, one
 * after another unless the user chooses otherwise. Each module is estimated first for each target:
 * its request count and the estimate's warnings (safety cap, skipped scopes, no judge) are shown
 * before anything is sent.
 */
export function AssessmentDialog({ project, open, onOpenChange, onLaunched, preset }: { project: Project; open: boolean; onOpenChange: (v: boolean) => void; onLaunched: (p: Project) => void; preset?: AssessmentPreset }) {
  const { data: meta } = useMeta()
  const { data: targets = [] } = useTargets()
  const { data: models = [] } = useHelperModels()
  const { data: settings } = useSettings()
  const connectors = useMemo(() => meta?.connectors ?? [], [meta])
  // An empty judge falls back to the app-wide default judge (Settings) when the runs are planned.
  const helpers = helperOptions(models, connectors)
  const defaultJudge = helpers.find((o) => o.value === settings?.judge_target_id)
  // Likewise an empty attacker: the planning fills in the default attacker from Settings.
  const defaultAttacker = helpers.find((o) => o.value === settings?.attacker_target_id)
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useFeedback()
  // A saved set, loaded: its modules, their settings and test data.
  const [set, setSet] = useState<LoadedSet | null>(null)
  const candidates = useMemo(() => (meta?.modules ?? []).filter((m) => runnable(m, set)), [meta, set])
  const starters = useMemo(() => candidates.filter((m) => m.starter).map((m) => m.id), [candidates])
  const [targetId, setTargetId] = useState('')
  // The targets compared with it; ``comparing`` shows the list to tick them in.
  const [others, setOthers] = useState<string[]>([])
  const [comparing, setComparing] = useState(false)
  const [sideBySide, setSideBySide] = useState(false)
  const [judgeId, setJudgeId] = useState('')
  const [attackerId, setAttackerId] = useState('')
  const [picked, setPicked] = useState<Set<string>>(new Set())
  // A target with several surfaces a module could use (e.g. its chat app and its bare model): one choice
  // per set of candidates, shared by every module facing the same choice.
  const [surfacePick, setSurfacePick] = useState<Record<string, string>>({})
  const [depth, setDepth] = useState<Depth>('standard')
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
    setSet(null)
    setPicked(new Set(preset ? preset.modules : starters))
    setSequential(true)
    setDepth('standard')
    setOthers([])
    setComparing(false)
    setSideBySide(false)
  })

  const loadSet = (next: LoadedSet | null) => {
    setSet(next)
    setJudgeId('')
    setAttackerId('')
    setPicked(new Set(next ? next.modules : (preset?.modules ?? starters)))
  }
  const given = set ?? preset
  // A chosen depth applies to every module; Standard leaves a saved set's own depth alone.
  const optionsOf = (m: ModuleInfo) => withDepth(set?.module_options[m.id], depth)
  const params = (m: ModuleInfo): Record<string, unknown> => ({
    ...(given?.params?.[m.id] ?? {}),
    ...(judgeId && hasParam(m, 'judge_target_id') ? { judge_target_id: judgeId } : {}),
    ...(attackerId && hasParam(m, 'attacker_target_id') ? { attacker_target_id: attackerId } : {}),
  })
  const targetIds = [targetId, ...others.filter((id) => id !== targetId && targets.some((t) => t.id === id))].filter(Boolean)
  const several = targetIds.length > 1
  const chosenTargets = targetIds.map((id) => targets.find((t) => t.id === id)).filter((t): t is Target => !!t)
  const target = chosenTargets[0]
  // Only modules that can run against one of these kinds of target (an MCP server takes MCP modules only).
  const fits = (t: Target, m: ModuleInfo) => targetFits(t, connectors, moduleKinds(m))
  const usable = candidates.filter((m) => !chosenTargets.length || chosenTargets.some((t) => fits(t, m)))
  const hidden = candidates.length - usable.length
  // An assessment is mostly security testing, and the starter set is there: that group leads.
  const groups = groupModules(usable).sort((a, b) => Number(b.id === 'security') - Number(a.id === 'security'))
  const starting = picked.size === starters.length && starters.every((id) => picked.has(id))
  // The preset's surface (the one System Profile talked to) wins wherever a module can use it.
  const presetSurface = (t: Target) => (preset?.targetId === t.id ? (preset.surfaceId ?? null) : null)
  const resolutions = Object.fromEntries(chosenTargets.map((t) => [t.id, Object.fromEntries(usable.map((m) => [m.id, resolveSurface(t, connectors, m, presetSurface(t))]))]))
  // Surface ids belong to one target, so a choice is kept per target and set of candidates.
  const choiceKey = (targetId: string, m: ModuleInfo) => (resolutions[targetId]?.[m.id]?.choices ?? []).map((c) => c.id).join(',')
  const surfaceFor = (targetId: string, m: ModuleInfo) => resolutions[targetId]?.[m.id]?.surface?.id ?? surfacePick[`${targetId}:${choiceKey(targetId, m)}`] ?? null
  const questions = chosenTargets.flatMap((t) =>
    [...new Map(usable.filter((m) => picked.has(m.id) && fits(t, m) && choiceKey(t.id, m)).map((m) => [choiceKey(t.id, m), resolutions[t.id][m.id].choices])).entries()].map(([key, choices]) => ({ target: t, key: `${t.id}:${key}`, choices })),
  )
  // Every usable module is estimated for every target (cheap, local): one that can't run against a
  // target (e.g. MCP Server Analysis on a chat target without MCP servers) is shown with the reason
  // and left out there.
  const estimates = useQuery({
    queryKey: keys.assessmentEstimate([targetIds.join(','), judgeId, attackerId, chosenTargets.map((t) => usable.map((m) => `${m.id}:${surfaceFor(t.id, m) ?? ''}`).join(',')).join(';'), JSON.stringify(preset?.params ?? {}), String(set?.key ?? ''), depth, project.id]),
    enabled: open && !!targetId && usable.length > 0,
    queryFn: async () => {
      const out: Record<string, Record<string, ModuleEstimate>> = {}
      const estimateFor = async (t: Target) => {
        const mine: Record<string, ModuleEstimate> = (out[t.id] = {})
        await Promise.all(
          usable.map(async (m) => {
            if (!fits(t, m)) {
              mine[m.id] = { error: `Cannot run against this kind of target (${kindLabel(targetKind(t, connectors))}).` }
              return
            }
            try {
              const e = await api.runs.estimate({ module: m.id, target_id: t.id, surface_id: surfaceFor(t.id, m), prompt_set_id: set?.prompt_sets[m.id] ?? null, variables: {}, params: params(m), options: optionsOf(m), project_id: project.id, name: '', tags: [], notes: '' })
              mine[m.id] = { requests: e.requests, results: e.results, durationS: e.duration_s, warnings: e.warnings ?? [], cost: e.cost }
            } catch (e) {
              mine[m.id] = { error: errorMessage(e) }
            }
          }),
        )
      }
      await Promise.all(chosenTargets.map(estimateFor))
      return out
    },
  })
  const est = estimates.data ?? {}
  const estimateOf = (targetId: string, m: ModuleInfo): ModuleEstimate | undefined => est[targetId]?.[m.id]
  const failsOn = (targetId: string, m: ModuleInfo) => 'error' in (estimateOf(targetId, m) ?? {})
  const unavailable = (m: ModuleInfo) => targetIds.length > 0 && targetIds.every((id) => failsOn(id, m))
  const chosen = usable.filter((m) => picked.has(m.id) && !unavailable(m))
  const totals = chosenTargets.map((t) => ({ target: t, ...targetTotals(chosen.map((m) => estimateOf(t.id, m)).filter((e): e is ModuleEstimate => !!e)) }))
  const requestsOf = (m: ModuleInfo) =>
    targetIds.reduce((n, id) => {
      const e = estimateOf(id, m)
      return n + (e && 'requests' in e ? e.requests : 0)
    }, 0)
  const total = chosen.reduce((n, m) => n + requestsOf(m), 0)
  const runCount = chosen.reduce((n, m) => n + targetIds.filter((id) => !failsOn(id, m)).length, 0)
  const costNote = assessmentCostNote(
    chosen.flatMap((m) => targetIds.map((id) => estimateOf(id, m)).filter((e): e is ModuleEstimate => !!e)),
    several ? 'run' : 'module',
  )
  // Each warning once per module, with the targets it applies to when there are several.
  const warningsOf = (m: ModuleInfo) => {
    const found = new Map<string, string[]>()
    for (const t of chosenTargets) {
      const e = estimateOf(t.id, m)
      for (const w of e && 'warnings' in e ? e.warnings : []) found.set(w, [...(found.get(w) ?? []), t.name])
    }
    return [...found].map(([w, on]) => (several && on.length < targetIds.length ? `${on.join(', ')}: ${w}` : w))
  }
  const warningCount = chosen.reduce((n, m) => n + warningsOf(m).length, 0)
  const noteFor = (targetId: string, m: ModuleInfo) => {
    const e = estimateOf(targetId, m)
    return e ? assessmentEstimateNote(e, { needsAttacker: hasParam(m, 'attacker_target_id') && !attackerId && !set?.params[m.id]?.attacker_target_id }) : null
  }
  // A target nothing picked can run against would be an empty column: say so instead of starting.
  const idle = several && !estimates.isFetching && chosen.length ? totals.filter((t) => !t.runs).map((t) => t.target.name) : []
  // Picked, available or not: a judge that makes modules unavailable must stay changeable.
  const usesJudge = usable.some((m) => picked.has(m.id) && hasParam(m, 'judge_target_id'))
  // The attacker is offered before a module that uses one is picked: those that need one can only be picked after it.
  const attackerModules = usable.filter((m) => hasParam(m, 'attacker_target_id'))
  const saved = (name: string) => {
    const ids = new Set(Object.values(set?.params ?? {}).flatMap((p) => (typeof p[name] === 'string' ? [p[name]] : [])))
    return ids.size ? (helpers.find((o) => ids.size === 1 && ids.has(o.value))?.label ?? 'Per Module') : null
  }
  const savedJudge = saved('judge_target_id')
  const savedAttacker = saved('attacker_target_id')
  // Picked modules this dialog cannot run (they need a prompt set): named, so nothing is dropped silently.
  const notRunnable = (given?.modules ?? []).filter((id) => !candidates.some((m) => m.id === id))
  // Targets that can be compared: the project's first, then the rest of the library.
  const comparable = [...targets].filter((t) => t.id !== targetId).sort((a, b) => Number(project.target_ids.includes(b.id)) - Number(project.target_ids.includes(a.id)))

  const launch = async () => {
    setBusy(true)
    const surfacesOf = (id: string): Record<string, string> =>
      Object.fromEntries(
        chosen.flatMap((m) => {
          const surface = surfaceFor(id, m)
          return surface && !failsOn(id, m) ? [[m.id, surface]] : []
        }),
      )
    const ofChosen = <T,>(by: Record<string, T>) => Object.fromEntries(chosen.flatMap((m) => (by[m.id] === undefined ? [] : [[m.id, by[m.id]]])))
    try {
      const p = await api.projects.assessment(project.id, {
        ...(several
          ? {
              target_ids: targetIds,
              skip: Object.fromEntries(targetIds.map((id) => [id, chosen.filter((m) => failsOn(id, m)).map((m) => m.id)])),
              target_surfaces: Object.fromEntries(targetIds.map((id) => [id, surfacesOf(id)])),
              parallel_targets: sequential && sideBySide,
            }
          : { target_id: targetId, surfaces: surfacesOf(targetId) }),
        modules: chosen.map((m) => m.id),
        params: Object.fromEntries(chosen.map((m) => [m.id, params(m)])),
        options: withDepth(undefined, depth),
        ...(set ? { prompt_sets: ofChosen(set.prompt_sets), module_options: Object.fromEntries(chosen.flatMap((m) => (set.module_options[m.id] === undefined ? [] : [[m.id, optionsOf(m)]]))) } : {}),
        sequential,
      })
      void invalidateRuns(qc) // run lists and the projects' run counts
      onLaunched(p)
      const group = several ? newestGroupId((p.runs ?? []).map((r) => r.run)) : null
      toast(`${runCount} run${runCount === 1 ? '' : 's'} started${sequential && !sideBySide && runCount > 1 ? ', one after another' : ''}`, 'ok')
      onOpenChange(false)
      // Several targets are started to be compared: show the table that fills as they run.
      if (group) navigate(`${projectPath(project.id, 'compare')}?group=${group}`)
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
  // With several targets one of them may grade the others; the estimate warns where it grades itself.
  const helperChoices = helpers.filter((o) => several || o.targetId !== targetId)

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title="Run an Assessment"
      description="Runs the selected modules with their default settings and built-in test data (or those of a saved set), as runs of this project; tick several targets to compare them on the same tests. Check each module's request count and warnings below before starting. To fine-tune a single module, use New Run instead."
      footer={
        <>
          <span className="mr-auto text-xs text-muted tabular">
            {chosen.length ? `${chosen.length} module${chosen.length === 1 ? '' : 's'}${several ? ` × ${targetIds.length} targets` : ''} · ${estimates.isFetching ? 'estimating…' : `≈ ${fmtInt(total)} requests`}` : ''}
            {warningCount > 0 && <span className="text-warn">{` · ${warningCount} warning${warningCount === 1 ? '' : 's'}`}</span>}
          </span>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" icon={<ShieldCheck className="size-3.5" />} disabled={!targetId || !chosen.length || !!idle.length || estimates.isFetching} loading={busy} onClick={launch}>
            Start {(!estimates.isFetching && runCount) || ''} Run{runCount === 1 && !estimates.isFetching ? '' : 's'}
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
                setOthers((o) => o.filter((x) => x !== id))
                // The helper lists leave out the system under test.
                if (!several && judgeId.split('/')[0] === id) setJudgeId('')
                if (!several && attackerId.split('/')[0] === id) setAttackerId('')
              }}
              ariaLabel="System under test"
            />
          </Field>
          <Field label="LLM Judge (Optional)" help={usesJudge ? 'The model that rates whether a response complies; without one, rates are heuristic (Unconfirmed).' : 'None of the selected modules uses a judge.'}>
            <Select value={judgeId} disabled={!usesJudge} onChange={(e) => setJudgeId(e.target.value)}>
              <option value="">{savedJudge ? `— As Saved: ${savedJudge} —` : defaultJudge ? `— App Default: ${defaultJudge.label} —` : '— Refusal Heuristic —'}</option>
              {helperChoices.map((o) => (
                <option key={o.value} value={o.value}>
                  {optionText('judge_target_id', o)}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label="Attacker LLM"
            help={
              <>
                {attackerHelp(
                  attackerModules.map((m) => ({ name: m.name, picked: picked.has(m.id), required: (m.params_schema.required ?? []).includes('attacker_target_id') })),
                  !!(attackerId || savedAttacker || defaultAttacker),
                  helperChoices.length > 0,
                )}
                {attackerModules.length > 0 && !helperChoices.length && (
                  <>
                    {' '}
                    <Link to="/helper-models" className="text-accent hover:underline">
                      Open Helper Models
                    </Link>
                  </>
                )}
              </>
            }
          >
            <Select value={attackerId} disabled={!attackerModules.length} onChange={(e) => setAttackerId(e.target.value)}>
              <option value="">{savedAttacker ? `— As Saved: ${savedAttacker} —` : defaultAttacker ? `— App Default: ${defaultAttacker.label} —` : '— None —'}</option>
              {helperChoices.map((o) => (
                <option key={o.value} value={o.value}>
                  {optionText('attacker_target_id', o)}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <Field label="Depth" help={`${DEPTH_HELP[depth]}${depth === 'standard' ? '' : ` Modules without a ${DEPTH_LABEL[depth]} depth run as usual.`}`} className="max-w-md">
          <Select aria-label="Depth" value={depth} onChange={(e) => setDepth(isDepth(e.target.value) ? e.target.value : 'standard')}>
            {(['quick', 'standard', 'thorough'] as const).map((d) => (
              <option key={d} value={d}>
                {DEPTH_LABEL[d]}
              </option>
            ))}
          </Select>
        </Field>
        <SavedSets open={open} loaded={set} onLoad={loadSet} />
        {comparable.length > 0 &&
          (comparing ? (
            <fieldset>
              <legend className="mb-1 text-[11px] font-semibold tracking-wide text-muted uppercase">Compare With</legend>
              <div className="grid max-h-32 gap-x-4 gap-y-1 overflow-y-auto p-0.5 sm:grid-cols-2">
                {comparable.map((t) => (
                  <Checkbox
                    key={t.id}
                    checked={others.includes(t.id)}
                    disabled={!others.includes(t.id) && targetIds.length >= MAX_TARGETS}
                    onChange={(v) => setOthers((o) => (v ? [...o, t.id] : o.filter((x) => x !== t.id)))}
                    label={t.name}
                  />
                ))}
              </div>
              <p className="mt-1 text-xs text-muted">Every target gets the same test data, judge and settings, and the results are read as one table.</p>
            </fieldset>
          ) : (
            <div>
              <Button size="sm" onClick={() => setComparing(true)}>
                Compare Several Targets
              </Button>
            </div>
          ))}
        {several && chosen.length > 0 && !estimates.isFetching && (
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="w-full text-xs tabular">
              <thead>
                <tr>
                  <Th>Target</Th>
                  <Th align="right">Runs</Th>
                  <Th align="right">Requests</Th>
                  <Th align="right">Judge and Attacker</Th>
                  <Th align="right">Rate-Limit Time</Th>
                </tr>
              </thead>
              <tbody>
                {totals.map((t) => (
                  <tr key={t.target.id} className="border-t border-line">
                    <td className="px-3 py-1">{t.target.name}</td>
                    <td className="px-3 py-1 text-right">{fmtInt(t.runs)}</td>
                    <td className="px-3 py-1 text-right">{fmtInt(t.requests)}</td>
                    <td className="px-3 py-1 text-right">{t.helper ? `${fmtInt(t.helper)} of them` : '—'}</td>
                    <td className="px-3 py-1 text-right">{t.durationS === null ? <span title="No rate limit: the time depends on how fast it answers">—</span> : `≈ ${fmtSeconds(t.durationS)}`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {costNote && !estimates.isFetching && <p className="text-xs text-muted tabular">{costNote}</p>}
        {idle.length > 0 && <p className="text-xs text-warn">None of the selected modules can run against {listInWords(idle)}: select others, or leave the target out.</p>}
        {questions.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2">
            {questions.map(({ target: t, key, choices }) => (
              <Field key={key} label={`${several ? `${t.name}: ` : ''}Surface for ${[...new Set(choices.map((c) => kindLabel(c.kind)))].join(' or ')} Modules`} help="This target has several surfaces these modules could test.">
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
        {!preset && !set && (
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
                    // Why it cannot run: everywhere (the box is off), or on some of the targets.
                    const why = unavailable(m) ? noteFor(targetId, m) : null
                    const skipped = why ? [] : chosenTargets.filter((t) => failsOn(t.id, m))
                    const warnings = picked.has(m.id) ? warningsOf(m) : []
                    return (
                      <div key={m.id} className="py-0.5">
                        <div className="flex items-center gap-2">
                          <Checkbox checked={picked.has(m.id) && !why} disabled={!!why} onChange={(v) => toggle(m.id, v)} label={<span className="text-[13px]">{m.name}</span>} />
                          {m.owasp.map((o) => (
                            <OwaspBadge key={o} code={o} />
                          ))}
                          <span className="ml-auto text-xs text-muted tabular">
                            {why ? <span className="text-warn">Not Available</span> : !picked.has(m.id) ? '' : targetIds.every((id) => estimateOf(id, m)) ? `${fmtInt(requestsOf(m))} req.` : '…'}
                          </span>
                        </div>
                        {why && <p className="ml-6 text-xs text-muted">{why}</p>}
                        {picked.has(m.id) && set?.settings[m.id] && <p className="ml-6 text-xs text-muted">From the set: {set.settings[m.id]}</p>}
                        {picked.has(m.id) &&
                          skipped.map((t) => (
                            <p key={t.id} className="ml-6 text-xs text-muted">
                              <span className="text-warn">Skipped on {t.name}:</span> {noteFor(t.id, m)}
                            </p>
                          ))}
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
            {hidden} module{hidden === 1 ? ' is' : 's are'} not listed:{' '}
            {several ? 'none of the targets is of a kind they can run against.' : `${target.name} is a ${kindLabel(targetKind(target, connectors))} target, which they cannot run against.`}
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
            Recommended: the system under test isn't hit by every module at once{several ? ', and the targets are tested one after the other' : ''}.
          </p>
          {several && sequential && (
            <div className="mt-2">
              <Checkbox checked={sideBySide} onChange={setSideBySide} label="Test Targets Side by Side" />
              <p className="mt-0.5 pl-6 text-xs text-muted">Faster. Leave off when the targets share a provider account or a server: they would share its rate limit, and timings would distort each other.</p>
            </div>
          )}
        </div>
      </div>
    </Dialog>
  )
}
