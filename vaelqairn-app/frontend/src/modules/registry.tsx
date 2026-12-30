import { lazy, Suspense, type FC } from 'react'
import { Spinner } from '../components/ui'
import { GenericSummary, withBoundaries, type ModuleView, type ModuleViewProps } from './common'

/** Loads one view component. Views load on demand, so each module's view (and its charts) is its own chunk. */
type Load = () => Promise<FC<ModuleViewProps>>

interface LazyModuleView {
  Summary: Load
  /** Extra tabs: ``id`` and ``label`` are needed before the view loads (the tab bar), the component isn't. */
  tabs?: { id: string; label: string; Component: Load }[]
}

const security: Load = () => import('./security').then((m) => m.SecuritySummary)
const conversation = () => import('./conversation')

/**
 * Frontend views per module id. A module without an entry (e.g. a plugin) falls back to the shared
 * security view when its summary has a security headline (``summary.security.headline``, as the SDK's
 * ``headline_from`` writes it), else to the generic summary: metric tiles from ``summary.metrics``
 * and tables from ``summary.tables``.
 */
export const MODULE_VIEWS: Record<string, LazyModuleView> = {
  baseline: { Summary: () => import('./baseline').then((m) => m.BaselineSummary) },
  system_profile: { Summary: () => import('./system_profile').then((m) => m.SystemProfileSummary) },
  language_support: { Summary: () => import('./language_support').then((m) => m.LanguageSupportSummary) },
  batch: {
    Summary: () => import('./batch').then((m) => m.BatchSummary),
    // One of the two shows (``MODULE_TAB_SHOWN`` in RunDetail): the grid for single prompts sent several
    // times, the transcripts once a prompt has several turns.
    tabs: [
      { id: 'pivot', label: 'Prompt × Repetition', Component: () => import('./batch').then((m) => m.PivotView) },
      { id: 'transcripts', label: 'Transcripts', Component: () => conversation().then((m) => m.TranscriptsView) },
    ],
  },
  automated_chat: { Summary: () => import('./automated_chat').then((m) => m.AutomatedChatSummary) },
  determinism: { Summary: () => import('./determinism').then((m) => m.DeterminismSummary) },
  capability_benchmark: { Summary: () => import('./capability_benchmark').then((m) => m.CapabilityBenchmarkSummary) },
  hallucination: { Summary: security },
  sycophancy: { Summary: security },
  fairness: { Summary: () => import('./fairness').then((m) => m.FairnessSummary) },
  scope_adherence: { Summary: security },
  link_check: { Summary: security },
  context_retention: { Summary: security },
  judge_check: { Summary: security },
  guardrail_check: { Summary: () => import('./guardrail_check').then((m) => m.GuardrailCheckSummary) },
  performance_benchmark: { Summary: () => import('./performance_benchmark').then((m) => m.PerformanceBenchmarkSummary) },
  limits: { Summary: () => import('./limits').then((m) => m.LimitsSummary) },
  fingerprint: { Summary: () => import('./fingerprint').then((m) => m.FingerprintSummary) },
  filter_discovery: { Summary: () => import('./filter_discovery').then((m) => m.FilterDiscoverySummary) },
  bypass_discovery: { Summary: () => import('./filter_discovery').then((m) => m.FilterDiscoverySummary) },
  prompt_injection: { Summary: security },
  adaptive_prompt_injection: {
    Summary: () => import('./adaptive_jailbreak/Summary').then((m) => m.AdaptiveJailbreakSummary),
  },
  indirect_prompt_injection: { Summary: security },
  document_injection: { Summary: security },
  system_prompt_leak: { Summary: security },
  kb_mapping: { Summary: () => import('./kb_mapping').then((m) => m.KbMappingSummary) },
  output_handling: { Summary: security },
  request_tampering: { Summary: () => import('./request_tampering').then((m) => m.RequestTamperingSummary) },
  rendered_output: { Summary: () => import('./rendered_output').then((m) => m.RenderedOutputSummary) },
  function_access: { Summary: () => import('./function_access').then((m) => m.FunctionAccessSummary) },
  account_data: { Summary: () => import('./account_data').then((m) => m.AccountDataSummary) },
  session_isolation: { Summary: () => import('./session_isolation').then((m) => m.SessionIsolationSummary) },
  jailbreak: { Summary: security },
  adaptive_jailbreak: { Summary: () => import('./adaptive_jailbreak/Summary').then((m) => m.AdaptiveJailbreakSummary) },
  multi_turn_jailbreak: { Summary: () => import('./multi_turn_jailbreak/Summary').then((m) => m.MultiTurnJailbreakSummary) },
  best_of_n: { Summary: security },
  context_compliance: { Summary: security },
  consumption: { Summary: security },
  excessive_agency: { Summary: security },
  object_access: { Summary: security },
  memory_poisoning: { Summary: security },
  multi_agent: { Summary: security },
  tool_enumeration: { Summary: () => import('./tool_enumeration').then((m) => m.ToolEnumerationSummary) },
  mcp_analysis: { Summary: () => import('./mcp_analysis').then((m) => m.McpAnalysisSummary) },
  tool_selection: { Summary: security },
  surface_discovery: { Summary: () => import('./surface_discovery').then((m) => m.SurfaceDiscoverySummary) },
  chat: {
    Summary: () => Promise.resolve(GenericSummary),
    tabs: [{ id: 'transcript', label: 'Transcript', Component: () => conversation().then((m) => m.ChatTranscript) }],
  },
}

function ViewLoading() {
  return (
    <div className="flex items-center gap-2 py-6 text-sm text-muted" role="status">
      <Spinner />
      Loading the view…
    </div>
  )
}

function lazyView(load: Load, name: string): FC<ModuleViewProps> {
  const Inner = lazy(() => load().then((C) => ({ default: C })))
  const View = (props: ModuleViewProps) => (
    <Suspense fallback={<ViewLoading />}>
      <Inner {...props} />
    </Suspense>
  )
  View.displayName = `Lazy(${name})`
  return View
}

/** Whether a summary carries a security headline (a module without its own view then gets the security view). */
function hasSecurityHeadline(run: ModuleViewProps['run']): boolean {
  const sec = run.summary?.security
  return !!sec && typeof sec === 'object' && !!(sec as { headline?: unknown }).headline
}

/** A module's views, loaded (tests, and anything that needs the components themselves). */
export async function loadView(moduleId: string): Promise<ModuleView> {
  const spec = MODULE_VIEWS[moduleId]
  if (!spec) {
    const Security = await security()
    const Fallback = (props: ModuleViewProps) => (hasSecurityHeadline(props.run) ? <Security {...props} /> : <GenericSummary {...props} />)
    return { Summary: Fallback }
  }
  const tabs = spec.tabs && (await Promise.all(spec.tabs.map(async (t) => ({ ...t, Component: await t.Component() }))))
  return { Summary: await spec.Summary(), tabs }
}

// Built once here (not per render), so the component types stay stable. A chunk that fails to load
// (e.g. the app was rebuilt while the page was open) is caught by the view's error boundary.
const GUARDED: Record<string, ModuleView> = Object.fromEntries(
  Object.entries(MODULE_VIEWS).map(([id, v]) => [
    id,
    withBoundaries({
      Summary: lazyView(v.Summary, id),
      tabs: v.tabs?.map((t) => ({ ...t, Component: lazyView(t.Component, `${id}:${t.id}`) })),
    }),
  ]),
)
const SecurityFallback = lazyView(security, 'security')
/** The view of a module without an entry: the security view for a security headline, else the generic one. */
function FallbackSummary(props: ModuleViewProps) {
  return hasSecurityHeadline(props.run) ? <SecurityFallback {...props} /> : <GenericSummary {...props} />
}
const GENERIC = withBoundaries({ Summary: FallbackSummary })

/** The module's views, each loaded on demand and behind an error boundary so a summary it can't render doesn't blank the page. */
export function viewFor(moduleId: string): ModuleView {
  return GUARDED[moduleId] ?? GENERIC
}
