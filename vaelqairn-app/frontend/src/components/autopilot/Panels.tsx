import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useAllTargets, usePromptSets, useSettings, useSuggestions } from '../../api/hooks'
import type { AutopilotSessionDetail, AutopilotTest, Severity } from '../../api/types'
import { digestOf, sessionActive } from '../../lib/autopilot'
import { DEPTH_LABEL } from '../../lib/depth'
import { notePath, runDetailPath } from '../../lib/paths'
import { groupOf } from '../../lib/suggestions'
import { fmtDate, fmtInt, humanize, isolate, plural } from '../../lib/utils'
import { SeverityBadge } from '../findings'
import { SuggestionReview } from '../reviewSuggestion'
import { Badge, Button, Spinner } from '../ui'
import { PromptSetLink, ResultBadge, TargetBadge } from './badges'

const Empty = ({ children }: { children: ReactNode }) => <p className="text-[13px] text-muted">{children}</p>

const PRIORITY_TONE = { high: 'accent', medium: 'neutral', low: 'neutral' } as const
const ORDER: Record<AutopilotTest['status'], number> = { running: 0, planned: 1, done: 2, skipped: 3 }

/** The tests of the plan: what runs now, what comes next, what came out. */
export function PlanPanel({ session }: { session: AutopilotSessionDetail }) {
  if (!session.plan.length) return <Empty>{['completed', 'stopped', 'failed'].includes(session.status) ? 'No plan was written: the session ended before it got that far.' : 'The plan is written once the session knows what the application is.'}</Empty>
  const several = session.targets.length > 1
  // Once the session is over, what is still planned will not run (an interrupted one can go on).
  const over = !sessionActive(session) && session.status !== 'interrupted'
  const rank = (t: AutopilotTest) => (over && t.status === 'planned' ? ORDER.skipped : ORDER[t.status])
  const tests = session.plan.toSorted((a, b) => rank(a) - rank(b))
  return (
    <ol className="flex flex-col divide-y divide-line">
      {tests.map((t) => (
        <li key={t.id} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0">
          <div className="flex flex-wrap items-center gap-1.5">
            {t.run_id ? (
              <Link to={runDetailPath({ id: t.run_id, project_id: session.project_id })} className="text-[13px] font-medium hover:text-accent hover:underline">
                {t.name}
              </Link>
            ) : (
              <span className="text-[13px] font-medium">{t.name}</span>
            )}
            {/* An interrupted session repeats the test it was cut off in. */}
            {t.status === 'running' && (sessionActive(session) ? <Spinner className="size-3.5" /> : <Badge tone="warn">Interrupted</Badge>)}
            {t.digest && <ResultBadge digest={t.digest} />}
            {t.source === 'accounts' && <Badge tone="accent">Compares Accounts</Badge>}
            {t.compared_with && <Badge tone="accent">Compares Roles</Badge>}
            {t.prompt_set && (
              <Badge tone="accent">
                <PromptSetLink set={t.prompt_set} />
              </Badge>
            )}
            {t.status === 'planned' && !over && <Badge tone={PRIORITY_TONE[t.priority]}>{`${humanize(t.priority)} Priority`}</Badge>}
            {(t.status === 'skipped' || (over && t.status === 'planned')) && <Badge>Not Run</Badge>}
            {t.status === 'done' && <Badge>{DEPTH_LABEL[t.depth]}</Badge>}
            {several && <TargetBadge name={session.targets.find((x) => x.id === t.target_id)?.name ?? t.target_id} />}
          </div>
          <p className="text-xs break-words text-muted">{t.hypothesis || t.reason}</p>
          {t.status === 'skipped' && t.hypothesis && <p className="text-xs break-words text-muted">{t.reason}</p>}
        </li>
      ))}
    </ol>
  )
}

/** The findings the session's runs suggest, to review and confirm. */
export function FindingsPanel({ session }: { session: AutopilotSessionDetail }) {
  // A deeper run repeats what the Quick one before it suggested: the later evidence counts.
  const seen = new Set<string>()
  const runs = session.steps
    .toReversed()
    .flatMap((s) => {
      const found = s.kind === 'run' && s.run_id && !s.detail.helper ? (digestOf(s)?.findings ?? []) : []
      const fresh = found.filter((f) => !seen.has(`${String(s.detail.module)}|${s.target_id}|${f.key}`))
      for (const f of fresh) seen.add(`${String(s.detail.module)}|${s.target_id}|${f.key}`)
      return fresh.length ? [{ step: s, runId: s.run_id ?? '', findings: fresh }] : []
    })
    .reverse()
  const [reviewing, setReviewing] = useState<string | null>(null)
  const groups = useSuggestions(session.project_id)
  const waiting = (groups ?? []).filter((g) => g.state === 'pending' && runs.some((r) => r.findings.some((f) => groupOf([g], r.runId, f.key))))
  const target = (id: string | null) => (session.targets.length > 1 ? session.targets.find((t) => t.id === id)?.name : undefined)
  if (!runs.length) return <Empty>No run of this session suggests a finding{session.finished_at ? '' : ' so far'}.</Empty>
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-muted">Suggestions: review the evidence, then add the ones you confirm to the project's findings.</p>
      {runs.map(({ step, runId, findings }) => (
        <div key={step.id}>
          <Link to={runDetailPath({ id: runId, project_id: session.project_id })} className="text-xs text-accent hover:underline">
            {step.title}
          </Link>
          {target(step.target_id) && <span className="text-xs text-muted"> on {target(step.target_id)}</span>}
          <ul className="mt-1 flex flex-col gap-1">
            {findings.map((f) => {
              const group = groups && groupOf(groups, runId, f.key)
              return (
                <li key={f.key} className="flex items-start gap-2 text-[13px]">
                  <SeverityBadge severity={f.severity as Severity} />
                  <span className="min-w-0 flex-1 break-words">{f.title}</span>
                  {group?.state === 'pending' ? (
                    <Button size="xs" aria-label={`Review “${isolate(f.title)}”`} onClick={() => setReviewing(group.id)}>
                      Review
                    </Button>
                  ) : (
                    groups && <span className="shrink-0 text-xs text-muted">{group ? 'Dismissed' : 'Added'}</span>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      ))}
      <SuggestionReview projectId={session.project_id} groups={waiting} openId={reviewing} onOpen={setReviewing} />
    </div>
  )
}

/** What the session was started with, and what you told it since. */
export function SetupPanel({ session }: { session: AutopilotSessionDetail }) {
  const { data: targets } = useAllTargets()
  const { data: sets } = usePromptSets()
  const { data: settings } = useSettings()
  const s = session.settings
  const helper = (ref: string | null) => (ref ? (targets ? (targets.find((t) => t.id === ref.split('/')[0])?.name ?? 'Deleted Model') : '…') : null)
  const appDefault = (ref: string | null | undefined) => (ref ? `App Default: ${helper(ref)}` : 'None')
  const guidance = session.steps.filter((x) => x.kind === 'guidance')
  const rows: [string, ReactNode][] = [
    ...(s.web
      ? ([
          ['Address', s.web.url],
          ['Hosts in Scope', [URL.canParse(s.web.url) ? new URL(s.web.url).host : s.web.url, ...s.web.allowed_hosts].join(', ')],
          ...(s.web.excluded_hosts?.length ? ([['Out of Scope', s.web.excluded_hosts.join(', ')]] satisfies [string, ReactNode][]) : []),
          ['Logins', s.web.logins.map((x) => (x.role ? `${x.label} (${x.role})` : x.label)).join(', ') || 'None'],
        ] satisfies [string, ReactNode][])
      : []),
    ['Targets', session.targets.map((t) => t.name).join(', ') || 'None yet'],
    ['Planner', session.rules_only ? `${helper(s.planner_target_id)} (rules took over)` : helper(s.planner_target_id)],
    ['LLM Judge', helper(s.judge_target_id) ?? appDefault(settings?.judge_target_id)],
    ['Attacker LLM', helper(s.attacker_target_id) ?? appDefault(settings?.attacker_target_id)],
    ['Budget', [`${fmtInt(s.budget.requests)} requests`, plural(s.budget.minutes, 'minute'), s.budget.tokens ? `${fmtInt(s.budget.tokens)} tokens` : ''].filter(Boolean).join(', ')],
    ...(s.web ? ([['Test Accounts', s.permissions.create_accounts ? `Up to ${s.web.new_accounts.per_role} with the role ${s.web.new_accounts.role}` : 'None created']] satisfies [string, ReactNode][]) : []),
    ['Your Prompt Sets', s.prompt_set_ids?.length ? s.prompt_set_ids.map((id) => sets ? (sets.find((x) => x.id === id)?.name ?? 'Deleted Set') : '…').join(', ') : 'None'],
    ['Tailored Prompts', s.tailor ? 'Written for the application' : 'Off'],
    ['Side Effects', s.permissions.side_effects ? 'Allowed' : 'Not allowed'],
    ['Focus', s.focus || '—'],
    ['Started', fmtDate(session.created_at)],
  ]
  return (
    <div className="flex flex-col gap-3">
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted">{label}</dt>
            <dd className="break-words">{value}</dd>
          </div>
        ))}
      </dl>
      {guidance.length > 0 && (
        <div>
          <p className="text-[11px] font-medium text-faint">Your Guidance</p>
          <ul className="list-disc pl-4 text-[13px]">
            {guidance.map((g) => (
              <li key={g.id} className="break-words">
                {g.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
      {session.note_id && (
        <Link to={notePath({ id: session.note_id, project_id: session.project_id })} className="text-[13px] text-accent hover:underline">
          Open Test Log
        </Link>
      )}
    </div>
  )
}
