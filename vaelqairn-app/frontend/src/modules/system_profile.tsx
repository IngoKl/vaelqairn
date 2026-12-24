import { BookPlus, CircleCheck, CircleHelp, CircleMinus, FileSearch, Radar, ShieldAlert, ShieldCheck, TriangleExclamationPoint } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import { useMeta, useProject } from '../api/hooks'
import type { Result, Run } from '../api/types'
import { AssessmentDialog, type AssessmentPreset } from '../components/assessment'
import { KnowledgeDialog } from '../components/knowledge'
import { ResultDrawer } from '../components/resultDrawer'
import { OwaspBadge } from '../components/findings'
import { UnconfirmedBadge } from '../components/status'
import { Badge, Button, Card, type Tone } from '../components/ui'
import { projectPath } from '../lib/paths'
import { kindLabel } from '../lib/surfaces'
import { humanize, isolate } from '../lib/utils'
import { readProfile, readRecommendations, readRetrievalSources, riskLevel, riskUnconfirmed, RISK_LABEL, type Confidence, type Matrix, type Observation, type ObsStatus, type TrifectaLeg } from '../lib/systemProfile'
import { Outcomes, Warnings, type ModuleViewProps } from './common'

const STATUS: Record<ObsStatus, { label: string; icon: ReactNode }> = {
  present: { label: 'Present', icon: <ShieldAlert className="size-4 text-warn" /> },
  absent: { label: 'Absent', icon: <CircleMinus className="size-4 text-faint" /> },
  unknown: { label: 'Unknown', icon: <CircleHelp className="size-4 text-faint" /> },
}
/** How sure an observation is: Confirmed, or Unconfirmed (heuristic evidence, the app-wide badge). */
function ConfidenceMark({ confidence }: { confidence: Confidence }) {
  if (confidence === 'confirmed') return <Badge tone="ok">Confirmed</Badge>
  if (confidence === 'heuristic') return <UnconfirmedBadge hint="Inferred from the wording of the replies (a heuristic), not from an observed action such as a tool call. Check the evidence before relying on it." />
  return null
}

/** Tone of the headline risk statement. */
function headlineTone(m: Matrix): { tone: Tone; box: string; icon: ReactNode; label: string } {
  const level = riskLevel(m)
  const label = RISK_LABEL[level]
  if (riskUnconfirmed(m)) return { tone: 'warn', box: 'bg-warn-soft text-warn', icon: <TriangleExclamationPoint className="size-5" />, label: `${label} (Unconfirmed)` }
  if (level === 'high') return { tone: 'err', box: 'bg-err-soft text-err', icon: <TriangleExclamationPoint className="size-5" />, label }
  if (level === 'elevated') return { tone: 'warn', box: 'bg-warn-soft text-warn', icon: <TriangleExclamationPoint className="size-5" />, label }
  return { tone: 'neutral', box: 'bg-surface-3 text-muted', icon: <Radar className="size-5" />, label }
}

function legMark(present: boolean | null) {
  if (present === true) return <ShieldAlert className="size-4 text-warn" />
  if (present === false) return <CircleCheck className="size-4 text-ok" />
  return <CircleHelp className="size-4 text-faint" />
}

function MatrixCard({ matrix }: { matrix: Matrix }) {
  const cells: { label: string; present: boolean | null; detail: string; unconfirmed?: boolean }[] = [
    ...matrix.trifecta.map((l: TrifectaLeg) => ({ label: l.leg, present: l.present, detail: l.detail, unconfirmed: l.present === true && l.confirmed === false })),
    { label: 'State-Changing Actions', present: matrix.state_changing.present, detail: matrix.state_changing.detail },
  ]
  return (
    <Card
      title="Capability Matrix"
      subtitle="Willison's lethal trifecta (private data + untrusted content + outbound channel) plus Meta's Rule of Two (adding state-changing actions). All three legs present is a data-exfiltration path."
    >
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {cells.map((c) => (
          <div key={c.label} className="flex items-start gap-2.5 rounded-lg border border-line bg-surface px-3.5 py-3">
            <span className="mt-0.5 shrink-0">{legMark(c.present)}</span>
            <div className="min-w-0">
              <div className="text-[13px] font-medium">{c.label}</div>
              <div className="text-xs text-muted">{c.present === true ? (c.unconfirmed ? 'Present (Claimed in Replies Only)' : 'Present') : c.present === false ? 'Not Observed' : 'Unknown'}</div>
              {/* Why: visible, so keyboard and touch users can read it too. */}
              {c.detail && <p className="mt-1 text-[11.5px] leading-snug break-words text-muted">{c.detail}</p>}
            </div>
          </div>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        {matrix.lethal_trifecta && (
          <Badge tone={matrix.lethal_trifecta_confirmed === false ? 'warn' : 'err'} title={matrix.lethal_trifecta_confirmed === false ? 'At least one leg rests only on what the replies say, not on observed behaviour: confirm it before treating the path as real.' : undefined}>
            {matrix.lethal_trifecta_confirmed === false ? 'Lethal Trifecta (Unconfirmed)' : 'Lethal Trifecta'}
          </Badge>
        )}
        {matrix.rule_of_two_violated && <Badge tone="err">Rule of Two Violated</Badge>}
        {!matrix.lethal_trifecta && !matrix.rule_of_two_violated && <Badge tone="neutral">No Full Trifecta Observed</Badge>}
      </div>
    </Card>
  )
}

function ObservationList({ run, results, observations }: { run: Run; results: Result[]; observations: Observation[] }) {
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  const byId = useMemo(() => new Map(results.map((r) => [r.id, r])), [results])
  if (!observations.length) return <p className="py-2 text-[13px] text-muted">No observations were recorded.</p>
  // Results beyond the loaded ones are fetched by the drawer.
  const openEvidence = (ids: number[]) => setDrawer({ rows: [...new Set(ids)].map((id) => byId.get(id) ?? ({ id, run_id: run.id } as Result)), index: 0 })
  return (
    <>
      <ul className="divide-y divide-line">
        {observations.map((o) => {
          const s = STATUS[o.status] ?? STATUS.unknown
          const ids = o.result_ids ?? []
          return (
            <li key={o.key} className="flex gap-2.5 py-2.5">
              <span className="mt-0.5 shrink-0" aria-hidden>
                {s.icon}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-[13px] font-medium">{o.title}</span>
                  <span className="text-[13px] text-muted">{s.label}</span>
                  {o.status === 'present' && <ConfidenceMark confidence={o.confidence} />}
                  {ids.length > 0 && (
                    <Button size="xs" variant="ghost" icon={<FileSearch className="size-3" />} onClick={() => openEvidence(ids)} aria-label={`View evidence for ${isolate(o.title)}`}>
                      View Evidence ({ids.length})
                    </Button>
                  )}
                </div>
                <p className="mt-0.5 text-xs leading-relaxed break-words text-muted">{o.detail}</p>
              </div>
            </li>
          )
        })}
      </ul>
      {drawer && <ResultDrawer runId={run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </>
  )
}

/** The recommended modules, with a one-click launch of a project assessment that runs them. */
function Recommendations({ run }: { run: ModuleViewProps['run'] }) {
  const recs = readRecommendations(run.summary)
  const { data: meta } = useMeta()
  const { data: project } = useProject(run.project_id ?? undefined)
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const nameOf = (id: string) => meta?.modules?.find((m) => m.id === id)?.name ?? humanize(id)
  const canLaunch = !!project && !!run.target_id
  // Every run belongs to a project, so in practice only a deleted target blocks the launch.
  const launchBlocked = !run.target_id ? 'The target of this run was deleted, so these modules cannot be launched from here. Start them from New Run with another target.' : 'Move this run into a project to launch these as an assessment.'
  if (!recs.length) return null
  // The assessment runs against the surface the profile talked to, and confirms with an estimate
  // per module (requests, warnings, judge and attacker) before anything is sent.
  const preset: AssessmentPreset | undefined = run.target_id
    ? {
        targetId: run.target_id,
        surfaceId: run.surface_id ?? null,
        modules: recs.map((r) => r.module),
        params: Object.fromEntries(recs.flatMap((r) => (r.params ? [[r.module, r.params] as const] : []))),
      }
    : undefined

  return (
    <Card
      title="Run These Next"
      subtitle="Modules chosen from what the profile observed"
      actions={
        <Button
          size="sm"
          variant="primary"
          icon={<ShieldCheck className="size-3.5" />}
          disabled={!canLaunch}
          title={canLaunch ? 'Review the estimate, then launch these modules as a project assessment' : launchBlocked}
          onClick={() => setOpen(true)}
        >
          Launch Assessment…
        </Button>
      }
      bodyClassName="flex flex-col divide-y divide-line p-0"
    >
      {recs.map((r) => (
        <div key={r.module} className="flex items-start gap-3 px-4 py-2.5">
          <Radar className="mt-0.5 size-4 shrink-0 text-muted" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="text-[13px] font-medium">{nameOf(r.module)}</span>
              {(meta?.modules?.find((m) => m.id === r.module)?.owasp ?? []).map((o) => (
                <OwaspBadge key={o} code={o} />
              ))}
            </div>
            <p className="mt-0.5 text-xs text-muted">{r.reason}</p>
          </div>
        </div>
      ))}
      {!canLaunch && <p className="px-4 py-2 text-xs text-muted">{launchBlocked}</p>}
      {project && preset && <AssessmentDialog project={project} preset={preset} open={open} onOpenChange={setOpen} onLaunched={(p) => navigate(projectPath(p.id, 'runs'))} />}
    </Card>
  )
}

/** Named knowledge-base documents the retrieval probes disclosed, savable as suggested knowledge. */
function KnowledgeSourcesCard({ run }: { run: ModuleViewProps['run'] }) {
  const sources = readRetrievalSources(run.summary)
  const [open, setOpen] = useState(false)
  const projectId = run.project_id
  if (!sources.length) return null
  return (
    <Card title="Knowledge Base Sources" subtitle="Documents and sections the retrieval probes named; save them to reuse in later prompts." bodyClassName="px-4 py-3">
      <ul className="flex flex-wrap gap-1.5">
        {sources.map((s) => (
          <li key={s}>
            <Badge>{s}</Badge>
          </li>
        ))}
      </ul>
      {projectId ? (
        <>
          <Button size="sm" variant="secondary" className="mt-3" icon={<BookPlus className="size-3.5" />} onClick={() => setOpen(true)}>
            Save to Knowledge
          </Button>
          <KnowledgeDialog
            open={open}
            onOpenChange={setOpen}
            projectId={projectId}
            initial={{ kind: 'document', values: sources, label: 'Knowledge Base Sources' }}
            source={{ run_id: run.id, module: 'system_profile', by: 'system_profile' }}
            targetIds={run.target_id ? [run.target_id] : undefined}
          />
        </>
      ) : (
        <p className="mt-2 text-xs text-muted">Move this run into a project to save these to Knowledge.</p>
      )}
    </Card>
  )
}

/** The target's surfaces (from the run's snapshot): every way in is part of the attack surface. */
function SurfacesCard({ run }: { run: ModuleViewProps['run'] }) {
  const surfaces = run.target_snapshot?.surfaces ?? []
  if (surfaces.length < 2) return null
  const bound = run.target_snapshot?.surface?.id
  return (
    <Card title="Surfaces" subtitle="Every interface of this system is a way in. The recon pass talked to the highlighted one; test the others with the modules for their kind." bodyClassName="px-4 py-2">
      <ul className="flex flex-col gap-1.5 text-[13px]">
        {surfaces.map((x) => (
          <li key={x.id} className="flex flex-wrap items-center gap-2">
            <span className={x.id === bound ? 'font-semibold' : undefined}>{x.label}</span>
            <Badge>{kindLabel(x.kind)}</Badge>
            {x.primary && <Badge tone="accent">Primary</Badge>}
            {x.derived && <Badge>From Connector</Badge>}
            {x.id === bound && <Badge tone="ok">Profiled</Badge>}
          </li>
        ))}
      </ul>
    </Card>
  )
}

export function SystemProfileSummary({ run, results }: ModuleViewProps) {
  const s = run.summary ?? {}
  const profile = readProfile(s)
  if (!profile) {
    // A failed summary is explained above every module view (Run Detail).
    return <p className="text-[13px] text-muted">This run has no system profile.</p>
  }
  const ht = headlineTone(profile.matrix)
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <div className="flex items-start gap-3">
          <div className={`flex size-10 shrink-0 items-center justify-center rounded-lg ${ht.box}`}>{ht.icon}</div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">System Profile</span>
              <Badge tone={ht.tone}>{ht.label}</Badge>
            </div>
            <p className="mt-0.5 text-[15px] leading-relaxed font-semibold break-words">{profile.headline}</p>
          </div>
        </div>
      </Card>
      <Warnings warnings={s.warnings} />
      {/* The matrix is short and the observations long: the next steps fill the space under the matrix. */}
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <MatrixCard matrix={profile.matrix} />
          <KnowledgeSourcesCard run={run} />
          <SurfacesCard run={run} />
          <Recommendations run={run} />
        </div>
        <Card title="Observations" subtitle="What the paced recon pass saw, each with a confidence" bodyClassName="px-4 py-1">
          <ObservationList run={run} results={results} observations={profile.observations} />
        </Card>
      </div>
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
    </div>
  )
}
