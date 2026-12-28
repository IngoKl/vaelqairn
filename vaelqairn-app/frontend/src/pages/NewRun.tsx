import { useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, BookOpen, ChevronDown, ChevronRight, FileText, RotateCcw, TriangleExclamationPoint } from 'lucide-react'
import { useEffect, useEffectEvent, useId, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { useKnowledge, useMeta, usePackCategories, usePromptSet, usePromptSets, useHelperModels, useSettings, useTargets, invalidateRuns } from '../api/hooks'
import type { JSONSchema, Run, RunCreate, RunEstimate, RunOptions, Target } from '../api/types'
import { InvalidFieldsScope, useInvalidFields } from '../components/invalidFields'
import { ConversationsNotice } from '../components/separateConversations'
import { DocumentGeneratorDialog } from '../components/documentGenerator'
import { Crumbs, Page } from '../components/Layout'
import { AssessmentLauncher, ModulePicker } from '../components/newRun/ModulePicker'
import { NeedsList } from '../components/newRun/NeedsList'
import { RunSummaryCard } from '../components/newRun/RunSummaryCard'
import { WizardSteps } from '../components/newRun/WizardSteps'
import { TagEditor } from '../components/misc'
import { defaultTargetId, ProjectTargetSelect } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { BypassPicker, BypassPreview } from '../components/bypasses'
import { PackHint } from '../components/packs'
import { ControlField, NumberInput, SchemaForm } from '../components/SchemaForm'
import { activeDangerFields, defaultsFor } from '../lib/schemaForm'
import { Badge, Button, Card, Checkbox, ErrorBox, Field, Input, Loading, Select, Textarea, useFeedback, useLeaveGuard } from '../components/ui'
import { MODULE_GROUPS } from '../lib/moduleGroups'
import { isReasoningEffort, REASONING_EFFORTS, REASONING_LABELS } from '../lib/reasoning'
import { moduleNeeds, openNeeds } from '../lib/moduleNeeds'
import { setOptionLabel } from '../lib/packs'
import { asRateUnit, fmtRate, RATE_UNITS, withRateOverride } from '../lib/rateUnits'
import { DEPTH_HELP, DEPTH_LABEL, depthsOf, isDepth } from '../lib/depth'
import { docRoute, moduleDocPath } from '../lib/docs'
import { projectPath, runDetailPath, runPath } from '../lib/paths'
import { setMatches } from '../lib/setModules'
import { kindLabel, kindsPhrase, moduleKinds, resolveSurface, targetFits, unfitSentence } from '../lib/surfaces'
import { useOnChange } from '../lib/useOnChange'
import { errorMessage, fmtInt, humanize, isKnowledgeVariable } from '../lib/utils'
import { ownedFills, projectFills, readableParamError } from '../lib/moduleParams'

/**
 * The module parameters Edit & Re-Run starts from: what the run asked for, not what its launch adapted
 * to the target (``params.requested`` keeps the values it changed, e.g. a scope it skipped). Re-Run
 * does the same, so a part that could not be tested then is tried again.
 */
export function prefillParams(run: Pick<Run, 'params'>): Record<string, unknown> {
  return { ...(run.params?.module ?? {}), ...(run.params?.requested ?? {}) }
}

/**
 * ``params`` without the names the module's schema no longer has (a launch refuses those), and which
 * were left out. A schema that takes extra names keeps everything.
 */
export function knownParams(params: Record<string, unknown>, schema: JSONSchema): { params: Record<string, unknown>; dropped: string[] } {
  const properties = schema.properties ?? {}
  if (schema.additionalProperties) return { params, dropped: [] }
  const dropped = Object.keys(params).filter((k) => !Object.hasOwn(properties, k))
  return { params: Object.fromEntries(Object.entries(params).filter(([k]) => !dropped.includes(k))), dropped }
}

/** Where a run's knowledge-filled values came from: ``kb.<name>`` variables and ``param:<name>`` parameters. */
export type KnowledgeRefs = Record<string, unknown>

/** The original run's typed variables for Edit & Re-Run: those its knowledge filled are left to be filled again. */
export function prefillVariables(params: { variables?: Record<string, string[]>; knowledge?: KnowledgeRefs }): Record<string, string[]> {
  const filled = params.knowledge ?? {}
  return Object.fromEntries(Object.entries(params.variables ?? {}).filter(([k]) => !(k in filled)))
}

/**
 * The original run's knowledge references that still hold for the new one: a ``kb.*`` variable left
 * untyped, a ``param:*`` parameter still at its original value.
 */
export function carriedKnowledge(knowledge: KnowledgeRefs, original: Record<string, unknown>, params: Record<string, unknown>, typed: Record<string, string[]>): KnowledgeRefs {
  return Object.fromEntries(
    Object.entries(knowledge).filter(([key]) => {
      if (key.startsWith('param:')) {
        const name = key.slice('param:'.length)
        return JSON.stringify(params[name]) === JSON.stringify(original[name])
      }
      return !typed[key]?.length
    }),
  )
}

/**
 * What the estimate of a run depends on: everything that is sent except its labels (name, tags and
 * notes), so typing a name neither asks for a new estimate nor holds back Launch Run meanwhile.
 */
export function estimateKey(body: RunCreate): string {
  return JSON.stringify({ ...body, name: '', tags: [], notes: '' })
}

export function NewRunPage() {
  const project = useCurrentProject()
  const [sp, setSp] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { data: meta } = useMeta()
  const { data: systems = [], isFetched: targetsLoaded } = useTargets()
  const { data: defaults } = useSettings()
  const { data: models = [] } = useHelperModels()
  const { data: sets = [], isFetched: setsLoaded } = usePromptSets()
  const packCategories = usePackCategories()
  const { confirm } = useFeedback()
  const [assessing, setAssessing] = useState(false)
  const [generating, setGenerating] = useState(false)
  const modules = (meta?.modules ?? []).filter((m) => !m.interactive)
  // Wizard: no (known) module in the URL → step 1 (pick one); otherwise step 2 (configure it).
  const moduleId = sp.get('module') ?? ''
  const mod = modules.find((m) => m.id === moduleId)
  // Judge Check runs on a helper model, every other module on a system under test.
  const onHelper = !!mod?.tests_helper
  const targets = onHelper ? models : systems
  // The project's own targets come first; any library target can be used (it then joins the project).
  // Only targets the module can run against qualify (a chat module can't use an MCP server endpoint).
  const fits = (t: Target) => targetFits(t, meta?.connectors ?? [], moduleKinds(mod))
  const targetId = defaultTargetId(project, targets, sp.get('target'), fits)
  const target = targets.find((t) => t.id === targetId)
  // Which of the target's surfaces (website, chat, model API, MCP) the module binds to, as the server
  // resolves it; a choice is offered when the target has several the module can use.
  const surfaceWanted = sp.get('surface')
  const surfaces = target && mod ? resolveSurface(target, meta?.connectors ?? [], mod, surfaceWanted) : null
  // A surface asked for in the URL (Edit & Re-Run, a link) that the target no longer has, or that this
  // module can't use: say so and ask for a choice instead of quietly running against another surface.
  const surfaceGone = !!surfaceWanted && !!surfaces && !surfaces.options.some((s) => s.id === surfaceWanted)
  const surfaceId = surfaceWanted && surfaces?.surface?.id === surfaceWanted ? surfaceWanted : null
  const chosenSurface = surfaceGone ? undefined : surfaces?.surface
  // Several surfaces fit and none is chosen yet (or the saved one is gone): the run needs a pick.
  const needsSurface = !!surfaces && surfaces.options.length > 0 && !chosenSurface
  // A target asked for in the URL (a link, Edit & Re-Run) that this module can't run against.
  const unfitWanted = mod ? targets.find((t) => t.id === sp.get('target') && !fits(t)) : undefined
  const noFittingTarget = !!mod && targets.length > 0 && !targets.some(fits)
  const setId = sp.get('set') ?? ''
  const { data: ps } = usePromptSet(setId || undefined)

  const [params, setParams] = useState<Record<string, unknown>>({})
  const [varText, setVarText] = useState<Record<string, string>>({})
  const [options, setOptions] = useState<RunOptions>({
    max_total_requests: 2000,
  })
  const [name, setName] = useState('')
  const [tags, setTags] = useState<string[]>([])
  const [notes, setNotes] = useState('')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const formId = useId()
  const [launching, setLaunching] = useState(false)
  // What takes effort to enter again (parameters, variables, notes) was edited: leaving asks first.
  const [edited, setEdited] = useState(false)
  useLeaveGuard(edited && !launching, { title: 'Discard This Run?', body: 'The run you set up has not been launched, and what you entered will be lost.', confirmLabel: 'Discard' })
  const [launchError, setLaunchError] = useState<unknown>(null)
  // "Edit & Re-Run": /new-run?from=<runId> pre-fills everything from that run.
  const fromId = sp.get('from')
  const pending = useRef<{ module: string; params: Record<string, unknown> } | null>(null)
  // The prefilled run's knowledge references and parameters, sent on so the new run records them too.
  const [prefillKnowledge, setPrefillKnowledge] = useState<{ module: string; refs: KnowledgeRefs; params: Record<string, unknown> } | null>(null)
  const [droppedParams, setDroppedParams] = useState<{ module: string; names: string[] } | null>(null)
  const [prefilled, setPrefilled] = useState<{ id: string; name: string; projectId: string | null; missingSet: boolean; missingTarget: boolean } | null>(null)

  const update = (k: string, v: string) => {
    const next = new URLSearchParams(sp)
    if (v) next.set(k, v)
    else next.delete(k)
    if (k === 'target') next.delete('surface') // surface ids belong to one target
    setSp(next, { replace: true })
  }

  // Switching steps pushes a history entry, so the browser's Back button returns to the module list.
  const chooseModule = (id: string | null) => {
    const next = new URLSearchParams(sp)
    if (id) next.set('module', id)
    else next.delete('module')
    setSp(next)
  }
  const step = mod ? 2 : 1
  // Remembered so "Change Module" can highlight what was picked before.
  const [lastModule, setLastModule] = useState('')
  useOnChange(mod?.id, (id) => {
    if (id) setLastModule(id)
  }, true)
  // A step change starts at the top; after the first render it also moves focus to the page, so the
  // next Tab reaches the new step instead of starting over at the sidebar.
  const firstStep = useRef(true)
  useEffect(() => {
    const main = document.querySelector('main')
    main?.scrollTo({ top: 0 })
    if (firstStep.current) firstStep.current = false
    else if (main && !main.contains(document.activeElement)) main.focus({ preventScroll: true })
  }, [step])

  // Waits for the target and prompt set lists: only then can a deleted target or set be told apart
  // (otherwise a deleted set's id would go into the URL and the estimate would fail on it).
  const listsLoaded = targetsLoaded && setsLoaded
  // Reads the lists and the URL as they are when the run arrives.
  const applyPrefill = useEffectEvent((r: Run) => {
    const p = (r.params ?? {}) as { options?: RunOptions; variables?: Record<string, string[]>; knowledge?: KnowledgeRefs }
    pending.current = { module: r.module, params: prefillParams(r) }
    setPrefillKnowledge(p.knowledge ? { module: r.module, refs: p.knowledge, params: prefillParams(r) } : null)
    // ``&depth=``: the same run again, at another depth (Next Steps on a Quick run).
    const depth = sp.get('depth')
    setOptions({ max_total_requests: 2000, ...(p.options ?? {}), ...(isDepth(depth) ? { depth } : {}) })
    setVarText(Object.fromEntries(Object.entries(prefillVariables(p)).map(([k, v]) => [k, v.join(String.fromCharCode(10))])))
    setTags(r.tags)
    setNotes(r.notes)
    const missingSet = !!r.prompt_set_id && !sets.some((x) => x.id === r.prompt_set_id)
    const missingTarget = !r.target_id || !targets.some((t) => t.id === r.target_id)
    setPrefilled({ id: r.id, name: r.name, projectId: r.project_id, missingSet, missingTarget })
    const next = new URLSearchParams(sp)
    next.delete('from')
    next.delete('depth')
    next.set('module', r.module)
    if (r.target_id && !missingTarget) next.set('target', r.target_id)
    if (r.target_id && !missingTarget && r.surface_id) next.set('surface', r.surface_id)
    else next.delete('surface')
    if (r.prompt_set_id && !missingSet) next.set('set', r.prompt_set_id)
    else next.delete('set')
    setSp(next, { replace: true })
  })
  useEffect(() => {
    if (!fromId || !listsLoaded) return
    api.runs
      .get(fromId)
      .then((r) => applyPrefill(r))
      .catch((e: unknown) => setLaunchError(e))
  }, [fromId, listsLoaded])

  // Another module (or a prefill) starts from its defaults, plus the prefilled run's parameters. A module
  // picked again (Back, then Forward) gets back what was set for it.
  const paramsOf = useRef<{ module: string | null; saved: Record<string, Record<string, unknown>> }>({ module: null, saved: {} })
  const applyModuleDefaults = useEffectEvent(() => {
    const kept = paramsOf.current
    if (kept.module) kept.saved[kept.module] = params
    kept.module = mod?.id ?? null
    if (!mod) return
    const pre = pending.current
    if (pre?.module === mod.id) {
      const { params: known, dropped } = knownParams(pre.params, mod.params_schema)
      setParams({ ...defaultsFor(mod.params_schema), ...known })
      setDroppedParams({ module: mod.id, names: dropped })
      pending.current = null
    } else if (!pre) setParams(kept.saved[mod.id] ?? defaultsFor(mod.params_schema))
  })
  useEffect(() => applyModuleDefaults(), [mod?.id, prefilled])

  // Fields marked ``x-canaries`` (e.g. System Prompt Leak's known fragments) take the project's
  // planted canaries of those kinds for the chosen target. Values added here are tracked, so a
  // different target swaps them without touching what you typed.
  // Fields marked ``x-knowledge`` (e.g. Knowledge Base Mapping's known documents) take the project's
  // confirmed knowledge entries of those kinds the same way, and fields marked ``x-owned`` (Cross-User Object
  // Access's foreign identifiers) those that belong to another user.
  const { data: knowledge } = useKnowledge(project.id, { status: 'confirmed' })
  const autoCanaries = useRef<Record<string, string[]>>({})
  const fromCanaries = mod ? projectFills(mod.params_schema, 'x-canaries', project.canaries ?? [], targetId, (c) => [c.value]) : {}
  const fromKnowledge = mod
    ? { ...projectFills(mod.params_schema, 'x-knowledge', knowledge ?? [], targetId, (e) => e.values), ...ownedFills(mod.params_schema, knowledge ?? [], targetId, surfaces?.surface?.id ?? 'primary') }
    : {}
  const wantedCanaries: Record<string, string[]> = { ...fromCanaries }
  for (const [field, values] of Object.entries(fromKnowledge)) wantedCanaries[field] = Array.from(new Set([...(wantedCanaries[field] ?? []), ...values]))
  const canaryCount = Object.values(fromCanaries).reduce((n, v) => n + v.length, 0)
  const knowledgeCount = Object.values(fromKnowledge).reduce((n, v) => n + v.length, 0)
  const canariesKey = JSON.stringify(wantedCanaries)
  const applyCanaries = useEffectEvent(() => {
    const wanted = wantedCanaries
    if (!Object.keys(wanted).length) return
    setParams((old) => {
      const next = { ...old }
      const added: Record<string, string[]> = {}
      for (const [field, values] of Object.entries(wanted)) {
        const prev = autoCanaries.current[field] ?? []
        const kept = (Array.isArray(next[field]) ? (next[field] as string[]) : []).filter((v) => !prev.includes(v))
        added[field] = values.filter((v) => !kept.includes(v))
        next[field] = [...kept, ...added[field]]
      }
      autoCanaries.current = added
      return next
    })
  })
  // After the module defaults above, so a module switch gets its canaries on top of them.
  useEffect(() => applyCanaries(), [mod?.id, prefilled, canariesKey])

  const variables = useMemo(() => {
    if (!ps) return [] as string[]
    return Array.from(new Set([...ps.detected_variables, ...ps.variables.map((v) => v.name)])).filter((v) => ps.detected_variables.includes(v))
  }, [ps])

  // ``{{kb.<name>}}`` variables are filled from the project's knowledge at launch; a typed value wins.
  const knowledgeEntry = (v: string) => knowledge?.find((e) => `kb.${e.name}` === v && (!e.target_id || e.target_id === targetId))

  // Another prompt set: one field per variable, keeping what was typed for variables it shares.
  useOnChange(ps, () => {
    if (!ps) return
    setVarText((old) => {
      const out: Record<string, string> = {}
      for (const v of variables) out[v] = old[v] ?? ps.variables.find((d) => d.name === v)?.default ?? ''
      return out
    })
  }, true)

  const needsSet = mod?.prompt_set === 'required'
  const usesSet = mod && mod.prompt_set !== 'none'
  const typedVariables = Object.fromEntries(
    Object.entries(varText)
      .map(([k, t]): [string, string[]] => [
        k,
        t
          .split(/\r?\n/)
          .map((x) => x.trim())
          .filter(Boolean),
      ])
      .filter(([, v]) => v.length > 0),
  )
  const knowledgeRefs = prefillKnowledge && prefillKnowledge.module === mod?.id ? carriedKnowledge(prefillKnowledge.refs, prefillKnowledge.params, params, typedVariables) : {}
  const body: (RunCreate & { knowledge?: KnowledgeRefs }) | null =
    mod && targetId
      ? {
          module: mod.id,
          target_id: targetId,
          surface_id: surfaceId,
          prompt_set_id: usesSet && setId ? setId : null,
          variables: typedVariables,
          params,
          options: withRateOverride(options),
          name,
          tags,
          notes,
          project_id: project.id,
          ...(Object.keys(knowledgeRefs).length ? { knowledge: knowledgeRefs } : {}),
        }
      : null
  const bodyKey = body ? estimateKey(body) : ''

  // The estimate of the configuration as it is: the last answer stays visible (dimmed) while the next
  // one is on its way; a configuration that can't run yet has none.
  const missingSet = needsSet && !setId
  const blocked = !body || missingSet || needsSurface
  const [estimated, setEstimated] = useState<{ key: string; estimate: RunEstimate | null; error: string | null } | null>(null)
  useOnChange(blocked, (isBlocked) => {
    if (isBlocked) setEstimated(null)
  })
  const estimate = blocked ? null : (estimated?.estimate ?? null)
  // A JSON parameter that does not parse keeps its last valid value: a launch would run with that, not with what is shown.
  const { invalid, report: reportInvalid } = useInvalidFields()
  const estError = invalid.length ? `“${invalid[0]}” is not valid JSON: fix it or empty the field` : blocked ? (missingSet ? 'Choose a prompt set' : needsSurface ? (surfaceGone ? 'Pick a surface: the saved one no longer exists' : 'Pick a surface') : null) : (estimated?.error ?? null)
  const estimating = !blocked && estimated?.key !== bodyKey
  useEffect(() => {
    if (blocked) return
    const request = JSON.parse(bodyKey) as RunCreate
    // An estimate for an older configuration that arrives late must not replace the current one.
    let stale = false
    const t = setTimeout(() => {
      api.runs
        .estimate(request)
        .then((e) => !stale && setEstimated({ key: bodyKey, estimate: e, error: null }))
        .catch((e: unknown) => !stale && setEstimated({ key: bodyKey, estimate: null, error: readableParamError(errorMessage(e)) }))
    }, 300)
    return () => {
      stale = true
      clearTimeout(t)
    }
  }, [bodyKey, blocked])

  // Switches that make the module send side-effecting requests (real tool calls, a GraphQL POST).
  const dangerOn = mod ? activeDangerFields(mod.params_schema, params) : []
  const launch = async () => {
    if (!body) return
    if (
      dangerOn.length &&
      !(await confirm({
        title: 'Send Side-Effecting Requests?',
        body: `${dangerOn.join(', ')} ${dangerOn.length === 1 ? 'is' : 'are'} on: the run sends requests that can change data or trigger actions on the system, not only read from it. Launch only against a system you are allowed to change.`,
        confirmLabel: 'Launch Anyway',
        danger: true,
      }))
    )
      return
    setLaunching(true)
    setLaunchError(null)
    try {
      const run = await api.runs.create(body)
      // The project's counts and running badge, run lists, tag suggestions and search now include it.
      void invalidateRuns(qc)
      // Replace: Back from the run should not land on a reset form.
      navigate(runPath(run), { replace: true })
    } catch (e) {
      setLaunchError(e)
      setLaunching(false)
    }
  }

  // Ctrl+Enter (Cmd+Enter) launches from anywhere in the form, as the Launch Run button would. Not
  // while a dialog is open (a confirmation, the document generator): it owns the keys.
  const canLaunch = !!estimate && !estError && !estimating && !launching
  const onLaunchKey = useEffectEvent((e: KeyboardEvent) => {
    if (e.key !== 'Enter' || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.isComposing) return
    if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return
    e.preventDefault()
    if (canLaunch) void launch()
  })
  useEffect(() => {
    if (step !== 2) return
    const listener = (e: KeyboardEvent) => onLaunchKey(e)
    window.addEventListener('keydown', listener)
    return () => window.removeEventListener('keydown', listener)
  }, [step])

  const bypassSteps = options.bypasses?.length ?? 0
  // Modules with a sequential mode (Determinism) send one request at a time whatever the run's concurrency.
  const sequential = params.mode === 'sequential'
  const moduleHasBypasses = !!mod && Object.values(mod.params_schema.properties ?? {}).some((p) => (p as { 'x-widget'?: string })['x-widget'] === 'bypasses')
  const eligibleSets = sets.filter((s) => !mod || setMatches(s, mod.id, modules))
  const pageProps = {
    title: 'New Run',
    docTitle: `New Run · ${project.name}`,
    breadcrumb: <Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'New Run' }]} />,
  }

  // Wait for the module list (and for an "Edit & Re-Run" source) before deciding which step to show.
  if (!meta || (fromId && !launchError)) {
    return (
      <Page {...pageProps}>
        <Loading />
      </Page>
    )
  }

  if (step === 1) {
    return (
      <Page {...pageProps} subtitle="Choose what kind of test to run. Next, you pick the target and prompt set and configure the module.">
        <WizardSteps step={1} />
        <ErrorBox error={launchError} />
        <ModulePicker
          modules={modules}
          lastId={lastModule}
          unknownId={moduleId || null}
          presetSet={sets.find((s) => s.id === setId) ?? null}
          chatPath={projectPath(project.id, `chat${targetId ? `?target=${targetId}` : ''}`)}
          onChoose={chooseModule}
          onAssess={() => setAssessing(true)}
        />
        <AssessmentLauncher project={project} open={assessing} onOpenChange={setAssessing} />
      </Page>
    )
  }

  return (
    <Page {...pageProps} subtitle="Pick a target and (usually) a prompt set, then launch. The run is saved in this project, so you can browse, compare and export the results later.">
      <WizardSteps step={2} moduleName={mod?.name} onBack={() => chooseModule(null)} />
      <div className="grid gap-5 lg:grid-cols-[1fr_300px]">
        <div className="flex min-w-0 flex-col gap-4">
          {prefilled && (
            <div className="flex items-start gap-2 rounded-lg border border-accent/40 bg-accent-soft px-3.5 py-2.5 text-[13px]">
              <RotateCcw className="mt-0.5 size-3.5 shrink-0 text-accent" />
              <div>
                Pre-filled from{' '}
                <Link to={runDetailPath({ id: prefilled.id, project_id: prefilled.projectId })} className="font-medium text-accent hover:underline">
                  {prefilled.name}
                </Link>
                . Change what you need (another target, a parameter, a bypass chain) and launch.
                {prefilled.missingTarget && <div className="text-warn">Its target no longer exists: pick one.</div>}
                {prefilled.missingSet && <div className="text-warn">Its prompt set no longer exists: pick one (or use the built-in pack).</div>}
                {droppedParams && droppedParams.module === mod?.id && droppedParams.names.length > 0 && (
                  <div className="text-warn">
                    Left out, as {mod.name} no longer has {droppedParams.names.length === 1 ? 'this setting' : 'these settings'}: {droppedParams.names.map(humanize).join(', ')}.
                  </div>
                )}
              </div>
            </div>
          )}
          {mod && (
            <Card
              title={
                <span className="flex items-center gap-1.5">
                  {mod.name}
                  {mod.source !== 'builtin' && <Badge tone="accent">Plugin</Badge>}
                </span>
              }
              subtitle={MODULE_GROUPS[mod.category]?.label ?? humanize(mod.category || 'evaluation')}
              actions={
                <Button size="sm" icon={<ArrowLeft className="size-3.5" />} onClick={() => chooseModule(null)}>
                  Change Module
                </Button>
              }
            >
              <p className="text-[13px] text-muted">{mod.description}</p>
              {mod.source === 'builtin' && (
                <Link to={docRoute(moduleDocPath(mod.id))} target="_blank" className="mt-2 inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline">
                  <BookOpen className="size-3.5" />
                  How It Works and How to Read the Results
                </Link>
              )}
            </Card>
          )}

          <Card title={onHelper ? 'Helper Model' : 'Target'}>
            {targets.length === 0 ? (
              <p className="text-[13px] text-muted">
                No {onHelper ? 'helper models' : 'targets'} yet —{' '}
                <Link to={onHelper ? '/helper-models' : '/targets'} className="text-accent hover:underline">
                  create one
                </Link>
                .
              </p>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field className="sm:col-span-2" label={onHelper ? 'Model to Check' : 'System Under Test'} help={onHelper ? 'The model you use, or want to use, as LLM judge.' : "The project's targets come first; a library target you pick joins the project."}>
                  <ProjectTargetSelect
                    helpers={onHelper}
                    project={project}
                    value={targetId}
                    onChange={(id) => update('target', id)}
                    ariaLabel={onHelper ? 'Model to check' : 'System under test'}
                    kinds={moduleKinds(mod)}
                    label={(t) => `${t.name} · ${meta?.connectors.find((c) => c.type_id === t.connector_type)?.display_name ?? t.connector_type}`}
                  />
                </Field>
                {surfaces && (surfaces.options.length > 1 || (surfaceGone && surfaces.options.length > 0)) && (
                  <Field
                    label="Surface"
                    required={!chosenSurface}
                    error={surfaceGone ? 'The surface this run used is no longer on the target (or this module cannot use it): pick the one to test.' : undefined}
                    help="Which of the system's interfaces the module tests: its chat, its bare model API, an MCP server or its website."
                  >
                    <Select aria-label="Surface" value={chosenSurface?.id ?? ''} onChange={(e) => update('surface', e.target.value)}>
                      {!chosenSurface && <option value="">— Pick a Surface —</option>}
                      {surfaces.options.map((o) => (
                        <option key={o.id} value={o.id}>
                          {`${o.label} (${kindLabel(o.kind)})${o.primary ? ' · Primary' : ''}${o.derived ? ' · From Connector' : ''}`}
                        </option>
                      ))}
                    </Select>
                  </Field>
                )}
                {chosenSurface && surfaces?.options.length === 1 && !chosenSurface.primary && (
                  <div className="self-end pb-1 text-xs text-muted">
                    Runs against {chosenSurface.label} ({kindLabel(chosenSurface.kind)})
                  </div>
                )}
                {target && chosenSurface && !onHelper && (
                  <div className="sm:col-span-2">
                    <ConversationsNotice key={`${target.id}/${chosenSurface.id}`} target={target} surface={chosenSurface} />
                  </div>
                )}
                {(() => {
                  // Reasoning effort, when the bound surface's connector has it (OpenAI-compatible APIs).
                  const s = chosenSurface
                  const schema = s ? meta?.connectors.find((c) => c.type_id === s.connector_type)?.config_schema : undefined
                  if (!s || !schema?.properties?.reasoning_effort) return null
                  const own = isReasoningEffort(s.config.reasoning_effort) ? REASONING_LABELS[s.config.reasoning_effort] : 'Model Default'
                  return (
                    <Field label="Reasoning Effort" help="How much a reasoning (thinking) model may think before it answers, in this run. Judge, attacker and driver keep their own target's setting.">
                      <Select aria-label="Reasoning effort" value={options.reasoning_effort ?? ''} onChange={(e) => setOptions((o) => ({ ...o, reasoning_effort: isReasoningEffort(e.target.value) ? e.target.value : null }))}>
                        <option value="">Target Setting ({own})</option>
                        {REASONING_EFFORTS.map((r) => (
                          <option key={r} value={r}>
                            {REASONING_LABELS[r]}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  )
                })()}
                {depthsOf(mod).length > 1 && (
                  <Field label="Depth" help={DEPTH_HELP[options.depth ?? 'standard']}>
                    <Select aria-label="Depth" value={options.depth ?? 'standard'} onChange={(e) => setOptions((o) => ({ ...o, depth: isDepth(e.target.value) ? e.target.value : 'standard' }))}>
                      {depthsOf(mod).map((d) => (
                        <option key={d} value={d}>
                          {DEPTH_LABEL[d]}
                        </option>
                      ))}
                    </Select>
                  </Field>
                )}
                {target && (
                  <div className="self-end pb-1 text-xs text-muted">
                    Defaults: {target.defaults.max_concurrency} concurrent · {fmtRate(target.defaults.rate_limit, target.defaults.rate_unit)}
                  </div>
                )}
                {(noFittingTarget || unfitWanted) && (
                  <div className="flex gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn sm:col-span-2">
                    <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
                    <span>
                      {noFittingTarget
                        ? `None of your targets can run ${mod?.name ?? 'this module'}: it needs ${kindsPhrase(moduleKinds(mod))}. `
                        : unfitWanted && `${unfitSentence(unfitWanted, meta?.connectors ?? [], mod?.name ?? 'This module', moduleKinds(mod))}${target ? ` ${target.name} is selected instead.` : ''} `}
                      {noFittingTarget && (
                        <Link to="/targets" className="font-medium underline">
                          Add or Edit a Target
                        </Link>
                      )}
                    </span>
                  </div>
                )}
              </div>
            )}
          </Card>

          {usesSet && (
            <Card title={`${mod?.benchmark ? 'Benchmark' : mod?.pack ? 'Test Data' : 'Prompt Set'}${needsSet ? '' : ' (Optional)'}`}>
              <div className="flex flex-col gap-4">
                {!mod?.pack && eligibleSets.length === 0 && (
                  <div className="rounded-md border border-dashed border-line px-3 py-2.5 text-[13px] text-muted">
                    {sets.length === 0 ? 'No prompt sets yet' : `No prompt set fits ${mod?.name ?? 'this module'} yet`}
                    {needsSet ? ': this module needs one.' : '.'}{' '}
                    <Link to="/prompt-sets" className="font-medium text-accent hover:underline">
                      Create a Set
                    </Link>{' '}
                    or{' '}
                    <Link to="/prompt-sets?paste=1" className="font-medium text-accent hover:underline">
                      Paste Prompts
                    </Link>
                    , then come back here.
                  </div>
                )}
                <Field label={mod?.benchmark ? 'Benchmark Set' : mod?.pack ? 'Prompt Set With the Test Data' : 'Prompts'}>
                  <Select value={setId} onChange={(e) => update('set', e.target.value)}>
                    <option value="">{needsSet ? '— Choose —' : mod?.benchmark ? '— Built-In Sample Benchmark —' : mod?.pack ? '— Built-In Pack —' : '— None (Use the Prompt Parameter) —'}</option>
                    {[...sets]
                      // only sets eligible for this module (plus the selected one, e.g. from a link)
                      .filter((s) => s.id === setId || !mod || setMatches(s, mod.id, modules))
                      .sort((a, b) => Number(b.tags.includes(`pack:${mod?.pack}`)) - Number(a.tags.includes(`pack:${mod?.pack}`)))
                      .map((s) => (
                        <option key={s.id} value={s.id}>
                          {setOptionLabel(s, packCategories, [`${fmtInt(s.prompt_count)} ${mod?.benchmark ? (s.prompt_count === 1 ? 'item' : 'items') : s.prompt_count === 1 ? 'prompt' : 'prompts'}`, mod && !setMatches(s, mod.id, modules) ? 'Not Eligible' : ''].filter(Boolean).join(', '))}
                        </option>
                      ))}
                  </Select>
                </Field>
                {mod?.pack && <PackHint pack={mod.pack} setId={setId} onUse={(id) => update('set', id)} />}
                {variables.length > 0 && (
                  <div className="flex flex-col gap-3">
                    <div className="text-xs text-muted">
                      Values for the set's variables — <strong>one value per line</strong>. Several values sweep every prompt that uses the variable.
                    </div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      {variables.map((v) => {
                        const n = (varText[v] ?? '').split(/\r?\n/).filter((x) => x.trim()).length
                        const def = ps?.variables.find((d) => d.name === v)
                        if (isKnowledgeVariable(v)) {
                          const entry = knowledgeEntry(v)
                          const fromKb = entry ? `From the project's knowledge: ${entry.values.length > 1 ? `${entry.values.length} values → sweep` : `“${entry.values[0].slice(0, 80)}”`}. Type here to override.` : undefined
                          return (
                            <Field key={v} label={<span className="font-mono">{`{{${v}}}`}</span>} help={n > 0 ? `${n} typed value${n > 1 ? 's' : ''} (instead of the knowledge entry)` : fromKb} error={n === 0 && knowledge && !entry ? 'No such entry in this project’s knowledge' : undefined}>
                              <Textarea rows={Math.max(2, Math.min(6, n + 1))} value={varText[v] ?? ''} placeholder={entry?.values.join(String.fromCharCode(10))} onChange={(e) => { setEdited(true); setVarText({ ...varText, [v]: e.target.value }) }} />
                            </Field>
                          )
                        }
                        // An empty field falls back to the set's default value (if it has one).
                        const fallback = n === 0 && def?.default ? `Empty: the set's default "${def.default}" is used` : undefined
                        return (
                          <Field
                            key={v}
                            label={<span className="font-mono">{`{{${v}}}`}</span>}
                            help={fallback || (n > 1 ? `${n} values → sweep${def?.description ? ` · ${def.description}` : ''}` : def?.description || undefined)}
                            error={n === 0 && !def?.default ? 'Needs a value' : undefined}
                          >
                            <Textarea rows={Math.max(2, Math.min(6, n + 1))} value={varText[v] ?? ''} onChange={(e) => { setEdited(true); setVarText({ ...varText, [v]: e.target.value }) }} />
                          </Field>
                        )
                      })}
                    </div>
                  </div>
                )}
              </div>
            </Card>
          )}

          {mod && Object.keys(mod.params_schema.properties ?? {}).length > 0 && (
            <Card
              title={`${mod.name} Parameters`}
              subtitle={
                [
                  canaryCount > 0 ? `Includes ${canaryCount} planted canar${canaryCount === 1 ? 'y' : 'ies'} from the project; edit them on the project overview.` : '',
                  knowledgeCount > 0 ? `Includes ${knowledgeCount} value${knowledgeCount === 1 ? '' : 's'} from the project's knowledge.` : '',
                ]
                  .filter(Boolean)
                  .join(' ') || undefined
              }
            >
              <NeedsList needs={openNeeds(moduleNeeds(mod), params, defaults)} detailed className="mb-4" />
              {mod.id === 'document_injection' && (
                <div className="mb-4 flex flex-wrap items-center gap-2 text-xs text-muted">
                  To try one poisoned document by hand first (e.g. upload it through the website):
                  <Button size="sm" icon={<FileText className="size-3.5" />} onClick={() => setGenerating(true)}>
                    Document Generator…
                  </Button>
                  <DocumentGeneratorDialog open={generating} onOpenChange={setGenerating} attachNote="Download the file and upload it yourself; the module's runs upload their own documents." />
                </div>
              )}
              <InvalidFieldsScope value={reportInvalid}>
                <SchemaForm schema={mod.params_schema} value={params} onChange={(v) => { setEdited(true); setParams(v) }} flagMissing channelOptions={{ channels: target?.channels, hasSecondAccount: !!target?.second_account, projectId: project.id, targetId: targetId || undefined }} />
              </InvalidFieldsScope>
            </Card>
          )}

          <Card
            title="Bypass Chain (Optional)"
            subtitle={
              moduleHasBypasses
                ? `Transforms every message before it is sent, on top of the module's own Bypasses: those are compared as separate variants, while this chain is applied after them to everything ${mod?.name ?? 'the module'} sends (probes included). Usually leave it empty here and pick bypasses in the parameters above.`
                : 'Transform every prompt before it is sent, e.g. Base64 or leetspeak. The original prompt is kept with each result.'
            }
          >
            <div className="flex flex-col gap-2">
              <BypassPicker value={options.bypasses ?? []} onChange={(b) => setOptions({ ...options, bypasses: b })} />
              {(options.bypasses ?? []).length > 0 && <BypassPreview text={ps?.prompts?.[0]?.turns?.[0] ?? 'Example prompt'} bypasses={options.bypasses ?? []} />}
            </div>
          </Card>

          <Card
            title={
              <button type="button" aria-expanded={showAdvanced} className="flex items-center gap-1 rounded focus-visible:outline-2 focus-visible:outline-accent" onClick={() => setShowAdvanced(!showAdvanced)}>
                {showAdvanced ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />} Pacing, Safety & Labels
              </button>
            }
            bodyClassName={showAdvanced ? 'p-4' : 'hidden'}
          >
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Concurrency" help={`Target default: ${target?.defaults.max_concurrency ?? '—'}`}>
                <Input
                  type="number"
                  min={1}
                  placeholder={String(target?.defaults.max_concurrency ?? '')}
                  value={options.concurrency ?? ''}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      concurrency: e.target.value ? Number(e.target.value) : null,
                    })
                  }
                />
              </Field>
              <Field label="Rate Limit" help={`Target: ${fmtRate(target?.defaults.rate_limit, target?.defaults.rate_unit)} · 0 disables`}>
                <Input
                  type="number"
                  min={0}
                  step="any"
                  placeholder={target?.defaults.rate_limit ? String(target.defaults.rate_limit) : 'unlimited'}
                  value={options.rate_limit ?? ''}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      rate_limit: e.target.value === '' ? null : Number(e.target.value),
                      // The unit belongs to the rate: clearing the rate drops its unit too.
                      ...(e.target.value === '' ? { rate_unit: null } : {}),
                    })
                  }
                />
              </Field>
              <Field label="Per" help={options.rate_limit == null ? 'Enter a rate limit first: the unit applies to it' : undefined}>
                <Select
                  disabled={options.rate_limit == null}
                  value={options.rate_limit == null ? '' : (options.rate_unit ?? '')}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      rate_unit: asRateUnit(e.target.value, null),
                    })
                  }
                >
                  <option value="">Target Default ({RATE_UNITS.find((u) => u.value === target?.defaults.rate_unit)?.label ?? '—'})</option>
                  {RATE_UNITS.map((u) => (
                    <option key={u.value} value={u.value}>
                      {u.label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Retries" help={`On 429 / 5xx · module default ${mod?.default_max_retries ?? '—'}`}>
                <Input
                  type="number"
                  min={0}
                  max={20}
                  placeholder={String(mod?.default_max_retries ?? '')}
                  value={options.max_retries ?? ''}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      max_retries: e.target.value === '' ? null : Number(e.target.value),
                    })
                  }
                />
              </Field>
              <Field label="Timeout (s)">
                <Input
                  type="number"
                  min={1}
                  placeholder={target?.defaults.timeout_s ? String(target.defaults.timeout_s) : 'connector default'}
                  value={options.timeout_s ?? ''}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      timeout_s: e.target.value === '' ? null : Number(e.target.value),
                    })
                  }
                />
              </Field>
              <ControlField id={`${formId}-cap`} name="max_total_requests" label="Safety Cap (Requests)">
                {/* Clearing the field shows the default instead of snapping to 1 (typing "500" would give "1500"). */}
                <NumberInput
                  ariaLabel="Safety cap (requests)"
                  integer
                  min={1}
                  max={1_000_000}
                  fallback={2000}
                  value={options.max_total_requests ?? 2000}
                  onChange={(v) => setOptions((o) => ({ ...o, max_total_requests: typeof v === 'number' ? Math.max(1, v) : 2000 }))}
                />
              </ControlField>
              <Field label="Safety Cap (Tokens)" help="Sent and received, judge and attacker included. Checked before each request, so requests in flight can overshoot it. Empty: no cap.">
                <Input
                  type="number"
                  min={1}
                  step={1}
                  placeholder="no cap"
                  value={options.max_total_tokens ?? ''}
                  onChange={(e) =>
                    setOptions({
                      ...options,
                      max_total_tokens: e.target.value === '' ? null : Number(e.target.value),
                    })
                  }
                />
              </Field>
              <ControlField id={`${formId}-breaker`} name="stop_after_failures" label="Stop After Identical Failures" help="Stops the run when this many requests in a row fail the same way (target down, wrong key). 0 never stops.">
                <NumberInput
                  ariaLabel="Stop after identical failures"
                  integer
                  min={0}
                  max={1_000_000}
                  fallback={DEFAULT_STOP_AFTER_FAILURES}
                  value={options.stop_after_failures ?? DEFAULT_STOP_AFTER_FAILURES}
                  onChange={(v) => setOptions((o) => ({ ...o, stop_after_failures: typeof v === 'number' ? Math.max(0, v) : DEFAULT_STOP_AFTER_FAILURES }))}
                />
              </ControlField>
              <Field help="The system may already have acted on the first attempt, so an agent could perform an action twice." className="justify-center">
                <Checkbox checked={!!options.retry_on_timeout} onChange={(v) => setOptions((o) => ({ ...o, retry_on_timeout: v }))} label="Retry Timeouts" />
              </Field>
            </div>
            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <Field label="Run Name" help="Defaults to module · target · prompt set">
                <Input value={name} onChange={(e) => setName(e.target.value)} />
              </Field>
              <Field label="Tags">
                <TagEditor tags={tags} onChange={setTags} />
              </Field>
              <Field label="Run Notes" className="sm:col-span-2" help="Printed under the run in the report. For notes you can search and link to results, use the project's Notes.">
                <Textarea rows={2} value={notes} onChange={(e) => { setEdited(true); setNotes(e.target.value) }} placeholder="Hypothesis, system version, anything you want to remember" />
              </Field>
            </div>
          </Card>
        </div>

        <RunSummaryCard
          project={project}
          mod={mod}
          target={target}
          targetId={targetId}
          hasTargets={targets.length > 0}
          usesSet={!!usesSet}
          setId={setId}
          setName={ps?.name}
          estimate={estimate}
          estimating={estimating}
          estError={estError}
          launchError={launchError}
          sequential={sequential}
          bypassSteps={bypassSteps}
          dangerOn={dangerOn}
          launching={launching}
          onLaunch={() => void launch()}
        />
      </div>
    </Page>
  )
}

/** Default of the run option ``stop_after_failures`` (``DEFAULT_STOP_AFTER_FAILURES`` on the server). */
const DEFAULT_STOP_AFTER_FAILURES = 25

