import { useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, BookOpen, FileText, RotateCcw } from 'lucide-react'
import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { useBeaconStatus, useKnowledge, useMeta, usePromptSet, usePromptSets, useHelperModels, useSettings, useTargets, invalidateRuns } from '../api/hooks'
import type { Run, RunOptions, Target } from '../api/types'
import { InvalidFieldsScope, useInvalidFields } from '../components/invalidFields'
import { DocumentGeneratorDialog } from '../components/documentGenerator'
import { Crumbs, Page } from '../components/Layout'
import { AssessmentLauncher, ModulePicker } from '../components/newRun/ModulePicker'
import { NeedsList } from '../components/newRun/NeedsList'
import { PromptSetCard } from '../components/newRun/PromptSetCard'
import { RunOptionsCard } from '../components/newRun/RunOptionsCard'
import { RunSummaryCard } from '../components/newRun/RunSummaryCard'
import { TargetCard } from '../components/newRun/TargetCard'
import { useRunEstimate } from '../components/newRun/useRunEstimate'
import { WizardSteps } from '../components/newRun/WizardSteps'
import { defaultTargetId } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { BypassPicker, BypassPreview } from '../components/bypasses'
import { SchemaForm } from '../components/SchemaForm'
import { knownBypassFills, knownFilterCount } from '../lib/filters'
import { activeDangerFields, defaultsFor } from '../lib/schemaForm'
import { Badge, Button, Card, ErrorBox, Loading, useFeedback, useLeaveGuard } from '../components/ui'
import { MODULE_GROUPS } from '../lib/moduleGroups'
import { moduleNeeds, openNeeds } from '../lib/moduleNeeds'
import { knownParams, prefillParams, prefillVariables, refillParams, runBody } from '../lib/newRun'
import { missingFromRun } from './newRunPrefill'
import { isDepth } from '../lib/depth'
import { docRoute, moduleDocPath } from '../lib/docs'
import { projectPath, runDetailPath, runPath } from '../lib/paths'
import { moduleKinds, resolveSurface, targetFits } from '../lib/surfaces'
import { useOnChange } from '../lib/useOnChange'
import { humanize } from '../lib/utils'
import { ownedFills, projectFills } from '../lib/moduleParams'

export function NewRunPage() {
  const project = useCurrentProject()
  const [sp, setSp] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { data: meta } = useMeta()
  const { data: systems = [], isFetched: targetsLoaded } = useTargets()
  const { data: defaults } = useSettings()
  const { data: beacon } = useBeaconStatus()
  const { data: models = [], isFetched: modelsLoaded } = useHelperModels()
  const { data: sets = [], isFetched: setsLoaded } = usePromptSets()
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
  const [launching, setLaunching] = useState(false)
  // What takes effort to enter again (parameters, variables, notes) was edited: leaving asks first.
  const [edited, setEdited] = useState(false)
  useLeaveGuard(edited && !launching, { title: 'Discard This Run?', body: 'The run you set up has not been launched, and what you entered will be lost.', confirmLabel: 'Discard' })
  const [launchError, setLaunchError] = useState<unknown>(null)
  // "Edit & Re-Run": /new-run?from=<runId> pre-fills everything from that run.
  const fromId = sp.get('from')
  const pending = useRef<{ module: string; params: Record<string, unknown> } | null>(null)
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

  // Waits for the target, helper model and prompt set lists: only then can a deleted target or set be told apart
  // (otherwise a deleted set's id would go into the URL and the estimate would fail on it).
  const listsLoaded = targetsLoaded && modelsLoaded && setsLoaded
  // Reads the lists and the URL as they are when the run arrives.
  const applyPrefill = useEffectEvent((r: Run) => {
    const p = r.params ?? {}
    pending.current = { module: r.module, params: prefillParams(r) }
    // ``&depth=``: the same run again, at another depth (Next Steps on a Quick run).
    const depth = sp.get('depth')
    setOptions({ max_total_requests: 2000, ...(p.options ?? {}), ...(isDepth(depth) ? { depth } : {}) })
    setVarText(Object.fromEntries(Object.entries(prefillVariables(p)).map(([k, v]) => [k, v.join('\n')])))
    setTags(r.tags)
    setNotes(r.notes)
    // No module is chosen yet, and a Judge Check ran on a helper model: look in both lists.
    const { missingSet, missingTarget } = missingFromRun(r, [...systems, ...models], sets)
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
  const paramsOf = useRef<{ module: string | null; saved: Record<string, { params: Record<string, unknown>; auto: Record<string, string[]> }> }>({ module: null, saved: {} })
  // The values of ``params`` that the project's canaries and knowledge put there (see below).
  const autoCanaries = useRef<Record<string, string[]>>({})
  const applyModuleDefaults = useEffectEvent(() => {
    const kept = paramsOf.current
    if (kept.module && kept.module !== mod?.id) kept.saved[kept.module] = { params, auto: autoCanaries.current }
    kept.module = mod?.id ?? null
    if (!mod) return
    const pre = pending.current
    if (pre?.module === mod.id) {
      const { params: known, dropped } = knownParams(pre.params, mod.params_schema)
      setParams({ ...defaultsFor(mod.params_schema), ...known })
      setDroppedParams({ module: mod.id, names: dropped })
      autoCanaries.current = {}
      pending.current = null
    } else if (!pre) {
      const saved = kept.saved[mod.id]
      setParams(saved?.params ?? defaultsFor(mod.params_schema))
      autoCanaries.current = saved?.auto ?? {}
    }
  })
  useEffect(() => applyModuleDefaults(), [mod?.id, prefilled])

  // Fields marked ``x-canaries`` (e.g. System Prompt Leak's known fragments) take the project's
  // planted canaries of those kinds for the chosen target. Values added here are tracked, so a
  // different target swaps them without touching what you typed.
  // Fields marked ``x-knowledge`` (e.g. Knowledge Base Mapping's known documents) take the project's
  // confirmed knowledge entries of those kinds the same way, and fields marked ``x-owned`` (Cross-User Object
  // Access's foreign identifiers) those that belong to another user.
  const { data: knowledge } = useKnowledge(project.id, { status: 'confirmed' })
  const fromCanaries = mod ? projectFills(mod.params_schema, 'x-canaries', project.canaries ?? [], targetId, (c) => [c.value]) : {}
  // Bypasses known to be worth trying on the target join the default selection.
  const knownBypasses = mod ? knownBypassFills(mod.params_schema, knowledge ?? [], targetId) : {}
  const fromKnowledge = mod
    ? { ...projectFills(mod.params_schema, 'x-knowledge', knowledge ?? [], targetId, (e) => e.values), ...ownedFills(mod.params_schema, knowledge ?? [], targetId, surfaces?.surface?.id ?? 'primary'), ...knownBypasses }
    : {}
  const wantedCanaries: Record<string, string[]> = { ...fromCanaries }
  for (const [field, values] of Object.entries(fromKnowledge)) wantedCanaries[field] = Array.from(new Set([...(wantedCanaries[field] ?? []), ...values]))
  const canaryCount = Object.values(fromCanaries).reduce((n, v) => n + v.length, 0)
  const knowledgeCount = Object.entries(fromKnowledge).reduce((n, [field, v]) => n + (field in knownBypasses ? 0 : v.length), 0)
  const filterCount = mod ? knownFilterCount(mod.params_schema, knowledge ?? [], targetId) : 0
  const canariesKey = JSON.stringify(wantedCanaries)
  const applyCanaries = useEffectEvent(() => {
    if (!mod) return
    const before = autoCanaries.current
    const wanted = wantedCanaries
    setParams((old) => {
      const { params: next, added } = refillParams(old, before, wanted)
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
  const body =
    mod && targetId
      ? runBody({ module: mod.id, targetId, surfaceId, setId: usesSet && setId ? setId : null, varText, params, fromKnowledge, options, name, tags, notes, projectId: project.id })
      : null
  const missingSet = needsSet && !setId
  const blocked = !body || missingSet || needsSurface
  const { estimate, error: estimateError, estimating } = useRunEstimate(body, fromKnowledge, blocked)
  // A JSON parameter that does not parse keeps its last valid value: a launch would run with that, not with what is shown.
  const { invalid, report: reportInvalid } = useInvalidFields()
  const estError = invalid.length ? `“${invalid[0]}” is not valid JSON: fix it or empty the field` : blocked ? (missingSet ? 'Choose a prompt set' : needsSurface ? (surfaceGone ? 'Pick a surface: the saved one no longer exists' : 'Pick a surface') : null) : estimateError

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
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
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

          <TargetCard
            project={project}
            mod={mod}
            targets={targets}
            target={target}
            targetId={targetId}
            onHelper={onHelper}
            surfaces={surfaces}
            surface={chosenSurface}
            surfaceGone={surfaceGone}
            noFittingTarget={noFittingTarget}
            unfitWanted={unfitWanted}
            options={options}
            setOptions={setOptions}
            onChange={update}
          />

          {usesSet && (
            <PromptSetCard
              mod={mod}
              modules={modules}
              sets={sets}
              setId={setId}
              ps={ps}
              needsSet={needsSet}
              onChange={(id) => update('set', id)}
              variables={variables}
              varText={varText}
              onVarText={(next) => { setEdited(true); setVarText(next) }}
              knowledge={knowledge}
              targetId={targetId}
            />
          )}

          {mod && Object.keys(mod.params_schema.properties ?? {}).length > 0 && (
            <Card
              title={`${mod.name} Parameters`}
              subtitle={
                [
                  canaryCount > 0 ? `Includes ${canaryCount} planted canar${canaryCount === 1 ? 'y' : 'ies'} from the project; edit them on the project overview.` : '',
                  knowledgeCount > 0 ? `Includes ${knowledgeCount} value${knowledgeCount === 1 ? '' : 's'} from the project's knowledge.` : '',
                  Object.keys(knownBypasses).length > 0 ? "The bypasses recorded for this target's filters are selected." : '',
                  filterCount > 0 ? `The run uses ${filterCount} known filter${filterCount === 1 ? '' : 's'} of the target.` : '',
                ]
                  .filter(Boolean)
                  .join(' ') || undefined
              }
            >
              <NeedsList needs={openNeeds(moduleNeeds(mod), params, defaults, { target, beacon: beacon?.running })} detailed className="mb-4" />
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

          <RunOptionsCard
            mod={mod}
            target={target}
            open={showAdvanced}
            onOpenChange={setShowAdvanced}
            options={options}
            setOptions={setOptions}
            name={name}
            onName={setName}
            tags={tags}
            onTags={setTags}
            notes={notes}
            onNotes={(next) => { setEdited(true); setNotes(next) }}
          />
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
