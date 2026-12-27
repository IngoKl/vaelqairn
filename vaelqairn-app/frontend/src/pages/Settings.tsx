import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { lastProjectPath } from '../lib/lastProject'
import { api } from '../api/client'
import { keys, useMeta, useAllTargets, useHelperModels, useSettings } from '../api/hooks'
import type { AppSettings } from '../api/types'
import { Page } from '../components/Layout'
import { EMBEDDING_CONNECTORS } from '../lib/schemaForm'
import { Button, Card, ErrorBox, Field, Input, Loading, Select, useFeedback, useLeaveGuard } from '../components/ui'
import { listInWords, modulesWithParam } from '../lib/moduleParams'
import { benchmarkHint, optionText } from '../lib/helperModels'
import { helperOptions } from '../lib/surfaces'

const TITLE = 'Settings'
const SUBTITLE = 'App-wide defaults. A run that leaves one of these empty inherits the value here.'

export function SettingsPage() {
  const { data: settings, isLoading, error } = useSettings()
  if (!settings) {
    return (
      <Page title={TITLE} subtitle={SUBTITLE}>
        {isLoading ? <Loading /> : <ErrorBox error={error ?? 'The settings could not be loaded.'} />}
      </Page>
    )
  }
  // Keyed by the saved values: the page opens on the cached settings while they are fetched again, and a
  // form started from stale ones (e.g. a default whose target was deleted since) would read as unsaved
  // and fail to save.
  return <SettingsForm key={JSON.stringify(settings)} settings={settings} />
}

/** The fields the form changed (``null`` empties one): only those are sent, so another tab's other changes stay. */
export function changedSettings(saved: AppSettings, form: AppSettings): Partial<AppSettings> {
  const keys = new Set([...Object.keys(saved), ...Object.keys(form)]) as Set<keyof AppSettings>
  return Object.fromEntries([...keys].filter((k) => (form[k] ?? null) !== (saved[k] ?? null)).map((k) => [k, form[k] || null]))
}

/** New Run with Judge Check on the chosen judge (``<target id>[/<surface id>]``). */
export function judgeCheckSearch(judge: string): string {
  const [target, surface] = judge.split('/')
  return new URLSearchParams({ module: 'judge_check', target, ...(surface ? { surface } : {}) }).toString()
}

/** The form, started from the saved settings. */
function SettingsForm({ settings }: { settings: AppSettings }) {
  const { data: all = [] } = useAllTargets()
  const { data: models = [] } = useHelperModels()
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [form, setForm] = useState<AppSettings>(settings)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<unknown>(null)
  // Named from the modules' parameters, so the help never goes stale when a module gains a judge.
  const judgeCount = modulesWithParam(meta?.modules ?? [], 'judge_target_id').length
  const embeddingModules = listInWords(modulesWithParam(meta?.modules ?? [], 'embedding_target_id'))
  const attackerCount = modulesWithParam(meta?.modules ?? [], 'attacker_target_id').length
  const inModules = (n: number) => (n ? ` in the ${n} modules that take one` : '')

  const dirty = JSON.stringify(form) !== JSON.stringify(settings)
  useLeaveGuard(dirty, { body: 'The settings have changes that are not saved yet.' })
  const save = async () => {
    setSaving(true)
    setSaveError(null)
    try {
      // The form starts again from what was saved (it is keyed by the saved settings).
      qc.setQueryData(keys.settings, await api.settings.patch(changedSettings(settings, form)))
      toast('Settings saved', 'ok')
    } catch (e) {
      setSaveError(e)
    } finally {
      setSaving(false)
    }
  }

  // A render helper, not a component: a component defined here would remount (and lose focus) on every change.
  const connectorName = (type: string) => meta?.connectors.find((c) => c.type_id === type)?.display_name ?? type
  // Only surfaces that can do the job are offered: a judge must be a chat system or model (not an MCP
  // server endpoint); embeddings need an OpenAI-compatible /embeddings endpoint. A target's other
  // surfaces appear as "Target › Surface". A saved default that no longer fits stays visible, marked, so
  // the user sees why it has to change.
  const targetField = (field: keyof AppSettings, label: string, help: string, embeddings: boolean) => {
    const options = helperOptions(models, meta?.connectors ?? [], embeddings ? EMBEDDING_CONNECTORS : undefined)
    const value = form[field]
    const saved = value ? all.find((t) => t.id === value.split('/')[0]) : undefined
    const unfit = !!value && !!saved && !options.some((o) => o.value === value)
    return (
      <Field
        label={label}
        help={!unfit && models.length > 0 && options.length === 0 ? `${help} None of your helper models can do this job yet.` : help}
        error={unfit ? saved?.purpose !== 'helper' ? 'This is a target you test. Pick a helper model, or copy it to them on the Targets page.' : `The saved model cannot do this job${embeddings ? ' (not OpenAI-compatible)' : ''}. Pick another one or None.` : undefined}
      >
        <Select value={value ?? ''} onChange={(e) => setForm({ ...form, [field]: e.target.value || null })}>
          <option value="">— None —</option>
          {unfit && saved && (
            <option value={value} disabled>
              {saved.name} ({saved.purpose === 'helper' ? 'cannot do this job' : 'a target'})
            </option>
          )}
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {benchmarkHint(field, o.benchmark) ? optionText(field, o) : `${o.label} · ${connectorName(o.connectorType)}`}
            </option>
          ))}
        </Select>
      </Field>
    )
  }

  return (
    <Page title={TITLE} subtitle={SUBTITLE}>
      <div className="flex max-w-2xl flex-col gap-5">
        <Card title="Grading & Scoring" subtitle="The LLM judge that grades responses, and the embeddings endpoint for semantic similarity.">
          <div className="flex flex-col gap-4">
            {targetField(
              'judge_target_id',
              'Default LLM Judge',
              `The judge${inModules(judgeCount)}: any capable chat model. Without one, they fall back to heuristics, marked Unconfirmed.`,
              false,
            )}
            {form.judge_target_id && (
              <p className="-mt-3 text-[11.5px] text-muted">
                <Link to={lastProjectPath('new-run', judgeCheckSearch(form.judge_target_id))} className="text-accent hover:underline">
                  Check This Judge
                </Link>{' '}
                gives it replies whose right verdict is known and counts how often it is right.
              </p>
            )}
            {targetField(
              'embedding_target_id',
              'Default Embeddings Model',
              `Semantic similarity${embeddingModules ? ` in ${embeddingModules}` : ''}. Needs an OpenAI-compatible /embeddings endpoint (mock server: model mock-embed).`,
              true,
            )}
            {models.length === 0 && (
              <p className="rounded-md bg-surface-2 p-2.5 text-xs text-muted">
                No helper models yet —{' '}
                <Link to="/helper-models" className="text-accent hover:underline">
                  create one
                </Link>{' '}
                to use as a judge, attacker or embeddings endpoint.
              </p>
            )}
          </div>
        </Card>

        <Card title="Attack Generation" subtitle="The LLMs that write attacks, play the user in Automated Chat and plan Autopilot sessions." bodyClassName="flex flex-col gap-4">
          {targetField(
            'attacker_target_id',
            'Default Attacker',
            `The attacker${inModules(attackerCount)}: a capable chat model that does not decline to write them.`,
            false,
          )}
          {targetField(
            'planner_target_id',
            'Default Planner',
            'The model that plans Autopilot sessions: the more capable, the better the plan. None: the default attacker plans.',
            false,
          )}
        </Card>

        <Card title="Token Prices" subtitle="Vaelqairn ships no price list: you enter prices on each target and helper model, per 1 million tokens.">
          <div className="max-w-48">
            <Field label="Currency" help="What you enter prices in, e.g. USD or €. Shown with every cost; nothing is converted.">
              <Input maxLength={12} value={form.currency ?? ''} onChange={(e) => setForm({ ...form, currency: e.target.value || null })} />
            </Field>
          </div>
        </Card>

        <ErrorBox error={saveError} />
        <div className="flex items-center gap-3">
          <Button variant="primary" loading={saving} disabled={!dirty} onClick={save}>
            Save Settings
          </Button>
          {dirty && <span className="text-xs text-muted">Unsaved changes</span>}
        </div>

        <p className="text-xs text-muted">
          To use another judge, attacker or embeddings model for one run, pick it on{' '}
          <Link to={lastProjectPath('new-run')} className="text-accent hover:underline">
            New Run
          </Link>
          .
        </p>
      </div>
    </Page>
  )
}
