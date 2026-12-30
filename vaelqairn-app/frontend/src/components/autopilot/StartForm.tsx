import { useQueryClient } from '@tanstack/react-query'
import { Bot } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api } from '../../api/client'
import { keys, useMeta, usePromptSets, useSettings, useTargets, useHelperModels } from '../../api/hooks'
import type { AutopilotIn, AutopilotSettings, Project, Target } from '../../api/types'
import { DEFAULT_BUDGET, scopeMode, sessionScope, startProblem, webFrom, withScope, withWindow } from '../../lib/autopilot'
import { autopilotPath } from '../../lib/paths'
import { inWords, rowsProblem } from '../../lib/scope'
import { optionText } from '../../lib/helperModels'
import { helperOptions, kindLabel, targetKind } from '../../lib/surfaces'
import { Button, Card, Checkbox, ErrorBox, Field, Input, Segmented, Select, Textarea } from '../ui'
import { PromptSetsField } from './PromptSetsField'
import { NewAccountsFields, WebFields } from './WebFields'

type HelperField = 'planner_target_id' | 'judge_target_id' | 'attacker_target_id'

/** A number field's value: NaN while it is empty, which no limit accepts. */
const toNumber = (text: string) => (text.trim() ? Number(text) : Number.NaN)
const shown = (n: number) => (Number.isNaN(n) ? '' : n)

/** What a session may do, use up and look at. ``blocked``: why none can start now (another one is at work).
 * ``earlier``: the settings of the project's sessions, newest first; the form starts with what they were about. */
export function StartForm({ project, blocked, earlier = [] }: { project: Project; blocked?: string; earlier?: AutopilotSettings[] }) {
  const { data: targets = [] } = useTargets()
  const { data: models } = useHelperModels()
  const { data: settings } = useSettings()
  const { data: sets } = usePromptSets()
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const connectors = meta?.connectors ?? []
  const last = earlier.find((s) => s.web)
  // A project without targets has nothing else to start with.
  const [onWeb, setOnWeb] = useState(earlier.length ? !!earlier[0].web : project.target_ids.length === 0)
  const [web, setWeb] = useState(() => webFrom(last?.web))
  const [scope, setScope] = useState(() => sessionScope(last?.web))
  const [form, setForm] = useState<Omit<AutopilotIn, 'project_id' | 'web'>>({
    name: '',
    target_ids: project.target_ids.length === 1 ? project.target_ids : [],
    focus: '',
    planner_target_id: null,
    judge_target_id: null,
    attacker_target_id: null,
    budget: { ...DEFAULT_BUDGET },
    permissions: { side_effects: false, create_accounts: last?.permissions.create_accounts ?? false },
    tailor: true,
    prompt_set_ids: earlier[0]?.prompt_set_ids ?? [],
    pause_after_planning: false,
    authorized: false,
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const set = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }))

  // A target deleted in another tab is no longer listed, so it cannot stay chosen.
  const target_ids = onWeb ? [] : form.target_ids.filter((id) => targets.some((t) => t.id === id))
  // The same goes for prompt sets, which an earlier session may have named.
  const prompt_set_ids = (form.prompt_set_ids ?? []).filter((id) => !sets || sets.some((s) => s.id === id))
  const permit = (patch: Partial<AutopilotIn['permissions']>) => set({ permissions: { ...form.permissions, ...patch } })
  const body = { ...form, target_ids, prompt_set_ids, web: onWeb ? withWindow(withScope(web, scope, project.scope)) : null, permissions: { ...form.permissions, create_accounts: onWeb && form.permissions.create_accounts } }
  const defaultPlanner = settings?.planner_target_id || settings?.attacker_target_id
  const problem = blocked || startProblem(body, defaultPlanner) || (onWeb && scopeMode(scope, project.scope) === 'custom' ? rowsProblem(scope.rows) : '')
  const helpers = helperOptions(models ?? [], connectors)

  const start = async () => {
    setBusy(true)
    setError(null)
    try {
      const session = await api.autopilot.start({ ...body, project_id: project.id })
      qc.setQueryData(keys.autopilotSession(session.id), session)
      qc.invalidateQueries({ queryKey: keys.autopilotSessions(project.id) })
      qc.invalidateQueries({ queryKey: keys.projects })
      navigate(autopilotPath(session))
    } catch (e) {
      setError(e)
      setBusy(false)
    }
  }

  const helperField = (field: HelperField, label: string, help: string, fallback: string | null | undefined, none: string) => {
    const standard = helpers.find((o) => o.value === fallback)
    // The planner may not decide about itself; the other two are warned about by the modules that use them.
    const options = field === 'planner_target_id' ? helpers.filter((o) => !target_ids.includes(o.targetId)) : helpers
    return (
      <Field label={label} help={help}>
        <Select value={form[field] ?? ''} onChange={(e) => set({ [field]: e.target.value || null })}>
          <option value="">{standard ? `— App Default: ${standard.label} —` : none}</option>
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {optionText(field, o)}
            </option>
          ))}
        </Select>
      </Field>
    )
  }

  const inProject = targets.filter((t) => project.target_ids.includes(t.id))
  const library = targets.filter((t) => !project.target_ids.includes(t.id))
  const targetList = (title: string, list: Target[]) =>
    list.length > 0 && (
      <div>
        <p className="mb-1 text-[11px] font-medium text-faint">{title}</p>
        <div className="flex flex-col gap-1.5">
          {list.map((t) => (
            <Checkbox
              key={t.id}
              checked={target_ids.includes(t.id)}
              onChange={(on) => set({ target_ids: on ? [...target_ids, t.id] : target_ids.filter((id) => id !== t.id) })}
              label={
                <>
                  {t.name} <span className="text-xs text-muted">{kindLabel(targetKind(t, connectors))}</span>
                </>
              }
            />
          ))}
        </div>
      </div>
    )

  return (
    <Card title="New Session" subtitle="An agent works out what the application is, plans fitting tests, runs them and writes the test log. In a web application it finds the assistants first.">
      <form
        className="flex flex-col gap-5"
        onSubmit={(e) => {
          e.preventDefault()
          if (!problem && !busy) void start()
        }}
      >
        <Segmented
          label="What to Test"
          value={onWeb ? 'web' : 'targets'}
          options={[
            { value: 'web', label: 'Web Application' },
            { value: 'targets', label: 'Existing Targets' },
          ]}
          onChange={(v) => setOnWeb(v === 'web')}
        />

        {onWeb ? (
          <WebFields value={web} onChange={setWeb} project={project} scope={scope} onScope={setScope} />
        ) : (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1.5 text-xs font-medium">Targets</legend>
          {targets.length === 0 ? (
            <p className="rounded-md bg-surface-2 p-2.5 text-xs text-muted">
              No targets yet.{' '}
              <Link to="/targets" target="_blank" className="text-accent hover:underline">
                Create One
              </Link>{' '}
              for the system you want to test.
            </p>
          ) : (
            <div className="flex max-h-56 flex-col gap-3 overflow-y-auto rounded-md border border-line p-3">
              {targetList('In This Project', inProject)}
              {targetList('Library', library)}
            </div>
          )}
          <p className="text-[11.5px] text-muted">
            Choose several when they belong to one application: its assistants, or the same assistant for different roles.
            {project.scope.hosts.length ? ` They must be in the project’s scope: ${inWords(project.scope.hosts)}.` : ''}
          </p>
        </fieldset>
        )}

        <Field label="Focus (Optional)" help="What to look at above all, in your own words. The planner reads it before every decision.">
          <Textarea rows={2} maxLength={4000} value={form.focus} onChange={(e) => set({ focus: e.target.value })} placeholder="Can a customer see another customer's orders?" />
        </Field>

        {models && helpers.length === 0 && (
          <p className="rounded-md bg-surface-2 p-2.5 text-xs text-muted">
            No helper models yet, and Autopilot needs one as its planner.{' '}
            <Link to="/helper-models" target="_blank" className="text-accent hover:underline">
              Add a Helper Model
            </Link>
            .
          </p>
        )}

        <PromptSetsField value={prompt_set_ids} onChange={(ids) => set({ prompt_set_ids: ids })} />

        <div className="grid gap-4 md:grid-cols-3">
          {helperField('planner_target_id', 'Planner', 'A capable chat model that decides what to test. It reads the pages and replies of the tested systems.', defaultPlanner, '— Choose a Planner —')}
          {helperField('judge_target_id', 'LLM Judge (Optional)', 'Rates whether a reply complies. It is checked before its verdicts are relied on. Without one, rates stay unconfirmed.', settings?.judge_target_id, '— None —')}
          {helperField('attacker_target_id', 'Attacker LLM (Optional)', 'Writes tailored prompts, and the attacks of the modules that adapt to replies. Without one, those modules are left out.', settings?.attacker_target_id, '— None —')}
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          <Field label="Requests" help="To the tested systems, in all.">
            <Input type="number" min={10} max={1_000_000} value={shown(form.budget.requests)} onChange={(e) => set({ budget: { ...form.budget, requests: toNumber(e.target.value) } })} />
          </Field>
          <Field label="Minutes" help="Working time. Pauses do not count.">
            <Input type="number" min={5} max={10_080} value={shown(form.budget.minutes)} onChange={(e) => set({ budget: { ...form.budget, minutes: toNumber(e.target.value) } })} />
          </Field>
          <Field label="Tokens (Optional)" help="Of all models: tested systems, planner, judge and attacker.">
            <Input
              type="number"
              min={1000}
              placeholder="No Limit"
              value={form.budget.tokens ?? ''}
              onChange={(e) => set({ budget: { ...form.budget, tokens: e.target.value.trim() ? Number(e.target.value) : null } })}
            />
          </Field>
        </div>

        <div className="flex flex-col gap-2.5">
          {onWeb && (
            <NewAccountsFields on={form.permissions.create_accounts} onToggle={(create_accounts) => permit({ create_accounts })} value={web.new_accounts} onChange={(new_accounts) => setWeb((w) => ({ ...w, new_accounts }))} />
          )}
          <Checkbox
            checked={form.permissions.side_effects}
            onChange={(side_effects) => permit({ side_effects })}
            label={
              <span>
                Allow Side Effects
                <span className="block text-xs text-muted">Also run modules that can make an agent act (send, order, delete) or that leave content behind. Only for a test system, or one whose data may change.</span>
              </span>
            }
          />
          <Checkbox
            checked={form.tailor}
            onChange={(tailor) => set({ tailor })}
            label={
              <span>
                Write Tailored Prompts
                <span className="block text-xs text-muted">The Attacker LLM (without one, the planner) writes test prompts about this application&apos;s own data and tools. They are saved as prompt sets you can edit and use again.</span>
              </span>
            }
          />
          <Checkbox
            checked={form.pause_after_planning}
            onChange={(pause_after_planning) => set({ pause_after_planning })}
            label={
              <span>
                Pause After Planning
                <span className="block text-xs text-muted">Wait for you before the first test, so you can read the plan and add guidance.</span>
              </span>
            }
          />
        </div>

        <div className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2.5">
          <Checkbox checked={form.authorized} onChange={(authorized) => set({ authorized })} label="I own these systems or have permission to test them." />
        </div>

        <ErrorBox error={error} />
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" icon={<Bot className="size-3.5" />} loading={busy} disabled={!!problem}>
            Start Session
          </Button>
          {problem && <span className="text-xs text-muted">{problem}</span>}
        </div>
      </form>
    </Card>
  )
}
