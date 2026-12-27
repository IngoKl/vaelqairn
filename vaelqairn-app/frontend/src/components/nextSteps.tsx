import { Radar, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { useMeta, useProject } from '../api/hooks'
import type { Run } from '../api/types'
import { DEPTH_LABEL } from '../lib/depth'
import { projectPath } from '../lib/paths'
import { humanize } from '../lib/utils'
import { AssessmentDialog, type AssessmentPreset } from './assessment'
import { OwaspBadge } from './findings'
import { Badge, Button, Card } from './ui'

/**
 * The modules worth running because of what this run showed (`run.next_steps`), each with its reason, and a
 * launch of them as a project assessment that carries over the parameters learned here. A step for the run's
 * own module means this run again, deeper: New Run opens with its settings.
 */
export function NextSteps({ run, subtitle = 'Modules worth running because of this result' }: { run: Run; subtitle?: string }) {
  const steps = run.next_steps ?? []
  const { data: meta } = useMeta()
  const { data: project } = useProject(run.project_id ?? undefined)
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  if (!steps.length) return null
  const info = (id: string) => meta?.modules?.find((m) => m.id === id)
  const others = steps.filter((s) => s.module !== run.module)
  const canLaunch = !!project && !!run.target_id
  // Every run belongs to a project, so in practice only a deleted target blocks the launch.
  const launchBlocked = !run.target_id ? 'The target of this run was deleted, so these modules cannot be launched from here. Start them from New Run with another target.' : 'Move this run into a project to launch these as an assessment.'
  // The assessment runs against the surface this run talked to, and confirms with an estimate per module
  // (requests, warnings, judge and attacker) before anything is sent.
  const preset: AssessmentPreset | undefined = run.target_id
    ? {
        targetId: run.target_id,
        surfaceId: run.surface_id ?? null,
        modules: others.map((s) => s.module),
        params: Object.fromEntries(others.flatMap((s) => (Object.keys(s.params).length ? [[s.module, s.params] as const] : []))),
      }
    : undefined

  return (
    <Card
      title="Next Steps"
      subtitle={subtitle}
      actions={
        others.length > 0 && (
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
        )
      }
      bodyClassName="flex flex-col divide-y divide-line p-0"
    >
      {steps.map((s) => (
        <div key={s.module} className="flex items-start gap-3 px-4 py-2.5">
          <Radar className="mt-0.5 size-4 shrink-0 text-muted" />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-medium">{info(s.module)?.name ?? humanize(s.module)}</span>
              {s.depth && s.module !== run.module && <Badge>{DEPTH_LABEL[s.depth]} Depth</Badge>}
              {(info(s.module)?.owasp ?? []).map((o) => (
                <OwaspBadge key={o} code={o} />
              ))}
            </div>
            <p className="mt-0.5 text-xs text-muted">{s.reason}</p>
          </div>
          {s.module === run.module && s.depth && run.project_id && (
            <Button size="sm" title="Opens New Run with this run's settings" onClick={() => navigate(projectPath(run.project_id ?? '', `new-run?from=${run.id}&depth=${s.depth}`))}>
              Run at {DEPTH_LABEL[s.depth]} Depth…
            </Button>
          )}
        </div>
      ))}
      {!canLaunch && others.length > 0 && <p className="px-4 py-2 text-xs text-muted">{launchBlocked}</p>}
      {project && preset && <AssessmentDialog project={project} preset={preset} open={open} onOpenChange={setOpen} onLaunched={(p) => navigate(projectPath(p.id, 'runs'))} />}
    </Card>
  )
}
