import { TriangleExclamationPoint } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'
import { Link } from 'react-router'
import { useMeta } from '../../api/hooks'
import type { ModuleInfo, Project, RunOptions, Surface, Target } from '../../api/types'
import { DEPTH_HELP, DEPTH_LABEL, depthsOf, isDepth } from '../../lib/depth'
import { fmtRate } from '../../lib/rateUnits'
import { isReasoningEffort, REASONING_EFFORTS, REASONING_LABELS } from '../../lib/reasoning'
import { kindLabel, kindsPhrase, moduleKinds, unfitSentence, type SurfaceResolution } from '../../lib/surfaces'
import { ProjectTargetSelect } from '../projects'
import { ConversationsNotice } from '../separateConversations'
import { Card, Field, Select } from '../ui'

/** Step 2: what is tested (or, for Judge Check, which helper model), on which surface, how deep and with how much reasoning. */
export function TargetCard({
  project,
  mod,
  targets,
  target,
  targetId,
  onHelper,
  surfaces,
  surface,
  surfaceGone,
  noFittingTarget,
  unfitWanted,
  options,
  setOptions,
  onChange,
}: {
  project: Project
  mod: ModuleInfo | undefined
  /** What the module can be pointed at: the systems under test, or the helper models. */
  targets: Target[]
  target: Target | undefined
  targetId: string
  /** The module checks a helper model (Judge Check). */
  onHelper: boolean
  surfaces: SurfaceResolution | null
  /** The surface the run binds to, once there is one. */
  surface: Surface | undefined
  /** The surface asked for is no longer there, or the module can't use it. */
  surfaceGone: boolean
  noFittingTarget: boolean
  /** The target asked for, when the module can't run against it. */
  unfitWanted: Target | undefined
  options: RunOptions
  setOptions: Dispatch<SetStateAction<RunOptions>>
  onChange: (field: 'target' | 'surface', value: string) => void
}) {
  const { data: meta } = useMeta()
  return (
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
              onChange={(id) => onChange('target', id)}
              ariaLabel={onHelper ? 'Model to check' : 'System under test'}
              kinds={moduleKinds(mod)}
              label={(t) => `${t.name} · ${meta?.connectors.find((c) => c.type_id === t.connector_type)?.display_name ?? t.connector_type}`}
            />
          </Field>
          {surfaces && (surfaces.options.length > 1 || (surfaceGone && surfaces.options.length > 0)) && (
            <Field
              label="Surface"
              required={!surface}
              error={surfaceGone ? 'The surface this run used is no longer on the target (or this module cannot use it): pick the one to test.' : undefined}
              help="Which of the system's interfaces the module tests: its chat, its bare model API, an MCP server or its website."
            >
              <Select aria-label="Surface" value={surface?.id ?? ''} onChange={(e) => onChange('surface', e.target.value)}>
                {!surface && <option value="">— Pick a Surface —</option>}
                {surfaces.options.map((o) => (
                  <option key={o.id} value={o.id}>
                    {`${o.label} (${kindLabel(o.kind)})${o.primary ? ' · Primary' : ''}${o.derived ? ' · From Connector' : ''}`}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          {surface && surfaces?.options.length === 1 && !surface.primary && (
            <div className="self-end pb-1 text-xs text-muted">
              Runs against {surface.label} ({kindLabel(surface.kind)})
            </div>
          )}
          {target && surface && !onHelper && (
            <div className="sm:col-span-2">
              <ConversationsNotice key={`${target.id}/${surface.id}`} target={target} surface={surface} projectId={project.id} />
            </div>
          )}
          {(() => {
            // Reasoning effort, when the bound surface's connector has it (OpenAI-compatible APIs).
            const schema = surface ? meta?.connectors.find((c) => c.type_id === surface.connector_type)?.config_schema : undefined
            if (!surface || !schema?.properties?.reasoning_effort) return null
            const own = isReasoningEffort(surface.config.reasoning_effort) ? REASONING_LABELS[surface.config.reasoning_effort] : 'Model Default'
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
  )
}
