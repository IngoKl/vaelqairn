import { Play, TriangleExclamationPoint } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useRuns } from '../../api/hooks'
import type { ModuleInfo, Project, RunEstimate, Target } from '../../api/types'
import { BASELINE_MODULE, describePatch, latencyDuration, patchApplied, readBaseline } from '../../lib/baseline'
import { projectPath } from '../../lib/paths'
import { fmtRate } from '../../lib/rateUnits'
import { BUILT_IN_PACK_HINT, promptSetCell } from '../../lib/runSet'
import { fmtMoney } from '../../lib/cost'
import { cn, fmtInt, fmtSeconds, humanize } from '../../lib/utils'
import { Button, Card, ErrorBox, Kbd, Spinner } from '../ui'

export interface RunSummaryCardProps {
  project: Project
  mod: ModuleInfo | undefined
  target: Target | undefined
  targetId: string
  /** Whether the library has any target (else the card says to create one). */
  hasTargets: boolean
  usesSet: boolean
  setId: string
  setName: string | undefined
  estimate: RunEstimate | null
  estimating: boolean
  estError: string | null
  launchError: unknown
  /** The module sends one request at a time (Determinism's sequential mode). */
  sequential: boolean
  bypassSteps: number
  dangerOn: string[]
  launching: boolean
  onLaunch: () => void
}

/**
 * New Run's sticky Summary: what will run, the server's estimate (requests, duration, helper models,
 * pacing), the target's latest baseline advice, warnings and the Launch Run button.
 */
/** Scroll to the first parameter the form marked as missing and focus its control. */
function showMissingField() {
  const field = document.querySelector<HTMLElement>('[data-missing-field]')
  if (!field) return
  field.scrollIntoView({ behavior: 'smooth', block: 'center' })
  field.querySelector<HTMLElement>('input, select, textarea, button')?.focus({ preventScroll: true })
}

export function RunSummaryCard({ project, mod, target, targetId, hasTargets, usesSet, setId, setName, estimate, estimating, estError, launchError, sequential, bypassSteps, dangerOn, launching, onLaunch }: RunSummaryCardProps) {
  const resolved = estimate?.options
  // Pacing the target's latest baseline in this project recommends but the target doesn't use yet.
  const { data: baselineRuns } = useRuns({ project_id: project.id, module: BASELINE_MODULE })
  const latestRun = (baselineRuns?.items ?? []).find((r) => r.target_id === targetId && r.status === 'completed')
  const latestBaseline = latestRun ? readBaseline(latestRun.summary) : null
  const baselineAdvice =
    latestBaseline && target
      ? latestBaseline.recommendations.flatMap((r) => (r.defaults_patch && !patchApplied(target.defaults, r.defaults_patch) ? describePatch(r.defaults_patch) : []))
      : []
  // Without a rate limit the server can't say how long a run takes; the baseline's median latency can.
  const medianMs = latestBaseline?.profile.latency_p50_ms ?? null
  const byLatency = estimate?.options ? latencyDuration(estimate.requests, medianMs, sequential ? 1 : estimate.options.concurrency) : null
  // Parameters that take a target (LLM judge, attacker, embeddings) and are left empty.
  const helperFields = Object.entries(mod?.params_schema.properties ?? {}).filter(([, p]) => (p as { 'x-widget'?: string })['x-widget'] === 'target')
  const setCell = promptSetCell(setName, !!mod?.pack)
  return (
    <div className="lg:sticky lg:top-4 lg:self-start">
      <Card title="Summary">
        <div className="flex flex-col gap-3 text-[13px]">
          <Row k="Module" v={mod?.name ?? '—'} />
          <Row k="Target" v={target?.name ?? '—'} />
          {usesSet && <Row k="Prompt Set" v={<span title={setCell.builtIn ? BUILT_IN_PACK_HINT : undefined}>{setCell.text}</span>} />}
          <div className="my-1 h-px bg-line" />
          {estimating && (
            <div className="flex items-center gap-2 text-muted" role="status">
              <Spinner /> {estimate ? 'Updating the estimate…' : 'Estimating…'}
            </div>
          )}
          {estimate ? (
            // A changed configuration dims the old numbers until its own estimate arrives.
            <div className={cn('flex flex-col gap-3 transition-opacity', estimating && 'opacity-50')} aria-busy={estimating}>
              {usesSet && setId && <Row k="Cases" v={fmtInt(estimate.cases)} />}
              <Row k="Requests" v={<span className="text-base font-semibold tabular">{fmtInt(estimate.requests)}</span>} />
              {estimate.cost && (
                <Row
                  k="Est. Cost"
                  v={
                    <span title={`The tested system only, at its token prices: the average tokens per request of ${fmtInt(estimate.cost.runs)} earlier ${estimate.cost.runs === 1 ? 'run' : 'runs'} of this module in this project, times this run's requests. Judge and attacker calls are not included.`}>
                      ≈ {fmtMoney(estimate.cost.amount, estimate.cost.currency)} <span className="text-muted">(tested only)</span>
                    </span>
                  }
                />
              )}
              <Row
                k="Est. Duration"
                v={
                  estimate.duration_s || byLatency ? (
                    <span title={byLatency ? `Requests × the baseline's median latency (${Math.round(medianMs ?? 0)} ms), ${sequential ? 1 : (resolved?.concurrency ?? 1)} at a time; retries and slow replies add to it` : 'Requests spaced by the rate limit'}>
                      {estimate.duration_s && (!byLatency || estimate.duration_s >= byLatency) ? `≥ ${fmtSeconds(estimate.duration_s)} (rate limit)` : `${(byLatency ?? 0) < 1 ? '< 1 s' : `≈ ${fmtSeconds(byLatency)}`} (baseline latency)`}
                    </span>
                  ) : (
                    <span title="Run the target's baseline to estimate from its latency">depends on latency</span>
                  )
                }
              />
              {helperFields.map(([field, prop]) => {
                const helper = estimate.helpers?.find((h) => h.param === field)
                const label = helper?.label ?? (prop as { title?: string }).title ?? humanize(field)
                return (
                  <Row
                    key={field}
                    k={label}
                    v={
                      helper ? (
                        <span title={helper.from_default ? 'The default from Settings (the parameter is empty)' : 'Set in the parameters'}>
                          {helper.target_name ?? 'Deleted target'}
                          {helper.from_default && <span className="text-muted"> (default)</span>}
                        </span>
                      ) : (
                        <span className="text-muted" title={field.includes('judge') ? 'No judge: the module scores with its heuristics. Pick one in the parameters, or set a default judge in Settings.' : 'Not set'}>
                          None
                        </span>
                      )
                    }
                  />
                )
              })}
              {resolved && (
                <Row
                  k="Pacing"
                  v={`${sequential ? '1× (sequential)' : `${resolved.concurrency}×`} · ${resolved.rate_limit ? fmtRate(resolved.rate_limit, resolved.rate_unit) : 'unlimited'} · ${resolved.max_retries} ${resolved.max_retries === 1 ? 'retry' : 'retries'}`}
                />
              )}
              {baselineAdvice.length > 0 && (
                <div className="rounded-md bg-surface-2 px-2.5 py-2 text-xs text-muted">
                  The latest baseline of this target recommends {baselineAdvice.map((a) => `${a.label.toLowerCase()} ${a.value}`).join(', ')}. Set it under Pacing, Safety & Labels, or apply it to the target on the{' '}
                  <Link to={projectPath(project.id)} className="text-accent hover:underline">
                    project overview
                  </Link>
                  .
                </div>
              )}
              {bypassSteps > 0 && <Row k="Bypass Chain" v={`${bypassSteps} step${bypassSteps === 1 ? '' : 's'}`} />}
              {dangerOn.length > 0 && <Row k="Side Effects" v={<span className="text-err">{dangerOn.join(', ')}</span>} />}
            </div>
          ) : null}
          {!hasTargets && (
            <p className="rounded-md bg-surface-2 p-2.5 text-xs text-muted">
              Create a{' '}
              <Link to="/targets" className="text-accent hover:underline">
                target
              </Link>{' '}
              first: a run needs a system to send its prompts to.
            </p>
          )}
          {estError && <ErrorBox error={estError} />}
          {estError?.includes(' is required') && (
            <Button size="xs" variant="ghost" className="self-start" onClick={showMissingField}>
              Show Field
            </Button>
          )}
          {estimate?.warnings.map((w) => (
            <div key={w} className={cn('flex gap-2 rounded-md border border-warn/30 bg-warn-soft px-2.5 py-2 text-xs text-warn', estimating && 'opacity-50')}>
              <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
              {w}
            </div>
          ))}
          <ErrorBox error={launchError} />
          <Button
            variant="primary"
            className="mt-1 h-9 w-full"
            icon={<Play className="size-4" />}
            disabled={!estimate || !!estError || estimating}
            title={estError ? 'Fix the problem above first' : !estimate || estimating ? (targetId ? 'Waiting for the estimate…' : 'Choose a target first') : 'Launch Run (Ctrl+Enter)'}
            loading={launching}
            onClick={onLaunch}
          >
            Launch Run
          </Button>
          <p className="-mt-1 text-center text-[11px] text-faint">
            <Kbd>Ctrl</Kbd>+<Kbd>Enter</Kbd> launches from anywhere in the form
          </p>
        </div>
      </Card>
    </div>
  )
}

function Row({ k, v }: { k: string; v: ReactNode }) {
  return (
    <div className="flex justify-between gap-3">
      <span className="text-muted">{k}</span>
      <span className="truncate text-right">{v}</span>
    </div>
  )
}
