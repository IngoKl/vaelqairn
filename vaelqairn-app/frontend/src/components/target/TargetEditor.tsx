/** The target editor: a system's surfaces (connectors), pacing, second account and connection test. */
import { Copy, Plus, RotateCcw, Trash } from 'lucide-react'
import { Suspense, useEffect, useEffectEvent, useId, useRef, useState, type ReactNode } from 'react'
import { api, ApiError } from '../../api/client'
import { useMeta } from '../../api/hooks'
import type { ConnectorInfo, ConversationHandling, DeliveryChannel, JSONSchema, Purpose, SecondAccount, Surface, SurfaceDefaults, SurfaceIn, Target, TargetDefaults, TargetIn } from '../../api/types'
import { handlingOf, withHandling } from '../../lib/separateConversations'
import { ConversationsCard } from '../separateConversations'
import { ImportWizard } from './import'
import { ControlField, NumberInput, SchemaForm, type ModelOptions } from '../SchemaForm'
import { defaultsFor, modelFields } from '../../lib/schemaForm'
import { Badge, Button, Card, Checkbox, ErrorBox, Field, Input, Menu, MenuItem, MenuSeparator, Select, TabPanel, Tabs, Textarea, useFeedback } from '../ui'
import { CONVERSATIONAL, kindLabel } from '../../lib/surfaces'
import { configErrorText, connectorOptionLabel, defaultTargetName, missingEndpoint, modelListKey, surfaceOfConfigError } from '../../lib/targets'
import { asRateUnit, fmtRate, RATE_UNITS } from '../../lib/rateUnits'
import { BlockSignaturesEditor } from '../detection'
import { DeliveryChannelsEditor } from '../channels'
import { InvalidFieldsScope, useInvalidFields } from '../invalidFields'
import { channelLabel, channelProblem } from '../../lib/channels'
import { asText } from '../../lib/utils'
import { ConnectionTest } from './ConnectionTest'
import { EditorShell, useEditorClose, type EditorLayout } from './EditorShell'
import { HowItWorks } from './Outline'

const EMPTY_DEFAULTS: TargetDefaults = { max_concurrency: 4, rate_limit: null, rate_unit: 'second', timeout_s: null }

/** One surface as the editor holds it (``key`` is local; ``id`` is empty until saved). */
type SurfaceDraft = SurfaceIn & { key: string }

let draftKey = 0
const nextKey = () => `new-${++draftKey}`

function draftOf(s: Surface): SurfaceDraft {
  return { key: s.id, id: s.id, name: s.name, kind: s.kind, connector_type: s.connector_type, config: s.config, second_account: s.second_account ?? null, defaults: s.defaults ?? null, primary: s.primary }
}

/** The kinds a surface on this connector may take (its default first). */
function kindsOf(c: Pick<ConnectorInfo, 'kind' | 'surface_kinds'> | undefined): string[] {
  return c?.surface_kinds.length ? c.surface_kinds : [c?.kind ?? 'chat']
}

/** What to add from the Add Surface menu: each kind with the connector it starts on. An A2A agent is a chat assistant with a
 * connector of its own, so entries are told apart by ``id``. */
const ADD_SURFACE: { id: string; kind: string; label: string; connectors: string[] }[] = [
  { id: 'chat', kind: 'chat', label: 'Chat Assistant', connectors: ['http_chat', 'ws_chat'] },
  { id: 'a2a', kind: 'chat', label: 'A2A Agent', connectors: ['a2a'] },
  { id: 'model_api', kind: 'model_api', label: 'Model API', connectors: ['openai_chat', 'openai_responses', 'anthropic'] },
  { id: 'mcp', kind: 'mcp', label: 'MCP Server', connectors: ['mcp_server'] },
  { id: 'website', kind: 'website', label: 'Website', connectors: ['website'] },
]

/** Why a surface can't be saved yet (empty when it can). */
function surfaceProblem(d: SurfaceDraft, connectors: ConnectorInfo[]): string {
  const c = connectors.find((x) => x.type_id === d.connector_type)
  if (!c) return connectors.length ? 'its connector is not installed: pick another connector or restore the plugin' : ''
  const noUrl = missingEndpoint(c.config_schema, d.config)
  if (noUrl) return `enter the ${noUrl === 'base_url' ? 'base URL' : 'URL'} in its configuration`
  if (modelFields(c.config_schema).some((k) => !asText(d.config[k]).trim())) return 'choose a model in its configuration'
  return ''
}

export function TargetEditor({ target, purpose = 'tested', layout = 'dialog', breadcrumb, startWith, startSurface, openGroup, closeOnSave = true, onClose, onSaved, onReload }: { target: Target | null; /** A helper model has one interface and none of what only a tested system has. */ purpose?: Purpose; layout?: EditorLayout; breadcrumb?: ReactNode; /** A new target's first surface: its ``id`` in the Add Surface menu. */ startWith?: string; /** The settings group to open and scroll to. */ openGroup?: string; /** The stored surface to open first; default: the primary. */ startSurface?: string; /** False: ``onSaved`` leaves the editor itself. */ closeOnSave?: boolean; onClose: () => void; onSaved: (saved: Target, created: boolean) => void; /** Opens the stored version again, after a save was refused because it changed elsewhere. */ onReload?: () => void }) {
  const { data: meta } = useMeta()
  const { toast } = useFeedback()
  // The version this editor started from: the server refuses a save over a newer one (another tab).
  const [openedAt] = useState(() => target?.updated_at)
  const [conflict, setConflict] = useState(false)
  const helper = purpose === 'helper'
  const thing = helper ? 'Helper Model' : 'Target'
  const connectors = meta?.connectors ?? []
  const saved = target?.surfaces ?? []
  const [form, setForm] = useState<Pick<TargetIn, 'name' | 'defaults' | 'notes' | 'application'>>(() =>
    target ? { name: target.name, defaults: target.defaults, notes: target.notes, application: target.application } : { name: '', defaults: { ...EMPTY_DEFAULTS }, notes: '', application: '' },
  )
  // A new target starts without surfaces: the first one added becomes the primary.
  const [drafts, setDrafts] = useState<SurfaceDraft[]>(() => {
    const start = ADD_SURFACE.find((a) => a.id === startWith)
    const startType = start?.connectors.find((t) => connectors.some((c) => c.type_id === t))
    if (!target && start && startType) return [{ key: 'primary', id: 'primary', name: '', kind: start.kind, connector_type: startType, config: defaultsFor(connectors.find((c) => c.type_id === startType)?.config_schema ?? {}), second_account: null, primary: true }]
    if (!target) return helper ? [{ key: 'primary', id: 'primary', name: '', kind: 'model_api', connector_type: 'openai_chat', config: defaultsFor(connectors.find((c) => c.type_id === 'openai_chat')?.config_schema ?? {}), second_account: null, primary: true }] : []
    const stored = saved.filter((s) => !s.derived).map(draftOf)
    if (stored.length) return stored
    // No stored surface (only derived ones): start from the target's own primary fields.
    return [{ key: 'primary', id: 'primary', name: '', kind: '', connector_type: target.connector_type, config: target.config, second_account: target.second_account, primary: true }]
  })
  const derived = saved.filter((s) => s.derived)
  // The id of the primary as stored (none for a new target).
  const storedPrimary = target ? (saved.find((s) => s.primary && !s.derived)?.id ?? 'primary') : null
  // The stored delivery channels are edited; the ones the connector derives are listed read-only.
  const [channels, setChannels] = useState<DeliveryChannel[]>(() => (target?.channels ?? []).filter((c) => !c.derived))
  const derivedChannels = (target?.channels ?? []).filter((c) => c.derived)
  const [selected, setSelected] = useState(() => drafts.find((d) => startSurface && d.id === startSurface)?.key ?? drafts.find((d) => d.primary)?.key ?? drafts[0]?.key ?? '')
  // Pacing the user set by hand is kept; until then a new target takes its primary connector's suggestion.
  const [pacingTouched, setPacingTouched] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<unknown>(null)
  // Anything the user changed (not the defaults filled in on open, nor an auto-picked model): closing then asks first.
  const [touched, setTouched] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const requestClose = useEditorClose(layout, onClose, touched)
  const editForm = (update: (f: typeof form) => typeof form) => {
    setTouched(true)
    setForm(update)
  }
  // The error sits above the surface editor, often scrolled out of view when Save is clicked.
  const errorRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (error) errorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [error])

  // A JSON field that does not parse keeps its last valid value: saving would store that, not what is shown.
  const { invalid, report: reportInvalid } = useInvalidFields()
  const primary: SurfaceDraft | undefined = drafts.find((d) => d.primary) ?? drafts[0]
  const primaryConnector = connectors.find((c) => c.type_id === primary?.connector_type)
  const current: SurfaceDraft | undefined = drafts.find((d) => d.key === selected) ?? primary
  const fallbackName = primary ? defaultTargetName(primary.config, primaryConnector?.display_name ?? primary.connector_type) : ''
  const labelOf = (d: SurfaceDraft) => d.name.trim() || kindLabel(d.kind || kindsOf(connectors.find((c) => c.type_id === d.connector_type))[0])
  const problems = meta ? drafts.map((d) => [d, surfaceProblem(d, connectors)] as const).filter(([, p]) => p) : []
  const channelIssue = channels
    .map((c, i) => [c, channelProblem(c, channels.filter((_, j) => j !== i).map((x) => x.id), !!primary?.second_account)] as const)
    .find(([, p]) => p)
  const saveBlock = !drafts.length
    ? 'Add a surface first'
    : problems.length
      ? `${drafts.length > 1 ? `${labelOf(problems[0][0])}: ` : ''}${problems[0][1].charAt(0).toUpperCase()}${problems[0][1].slice(1)}`
      : channelIssue
        ? `Delivery channel ${channelLabel(channelIssue[0])}: ${channelIssue[1]}`
        : invalid.length
          ? `“${invalid[0]}” is not valid JSON: fix it or empty the field`
          : ''
  /** A new target whose pacing is untouched takes the suggested pacing of its (new) primary connector. */
  const suggestPacing = (connectorType: string) => {
    if (target || pacingTouched) return
    const c = connectors.find((x) => x.type_id === connectorType)
    // Pacing only: prices and block signatures already typed stay.
    setForm((f) => ({ ...f, defaults: { ...f.defaults, ...EMPTY_DEFAULTS, ...(c?.suggested_defaults ?? {}) } }))
  }

  /** ``touch: false`` for changes the editor makes by itself (an auto-picked model). */
  const patch = (key: string, p: Partial<SurfaceDraft>, touch = true) => {
    if (touch) setTouched(true)
    setDrafts((ds) => ds.map((d) => (d.key === key ? { ...d, ...p } : d)))
  }
  /** Only the role changes here: on save, the server moves how conversations are kept with its surface. */
  const makePrimary = (key: string) => {
    setTouched(true)
    const d = drafts.find((x) => x.key === key)
    setDrafts((ds) => ds.map((x) => ({ ...x, primary: x.key === key })))
    if (d) suggestPacing(d.connector_type)
  }
  /** Removes a surface; removing the primary (only possible on a new target) promotes the next one. */
  const remove = (key: string) => {
    setTouched(true)
    const rest = drafts.filter((d) => d.key !== key)
    if (rest.length && !rest.some((d) => d.primary)) {
      rest[0] = { ...rest[0], primary: true }
      suggestPacing(rest[0].connector_type)
    }
    setDrafts(rest)
    if (selected === key) setSelected((rest.find((d) => d.primary) ?? rest[0])?.key ?? '')
  }
  const add = (kind: string, connectorType: string, config?: Record<string, unknown>, name = '', defaults: SurfaceDefaults | null = null) => {
    const c = connectors.find((x) => x.type_id === connectorType)
    const first = drafts.length === 0
    const d: SurfaceDraft = { key: nextKey(), name, kind, connector_type: connectorType, config: config ?? (c ? defaultsFor(c.config_schema) : {}), defaults, primary: first }
    setTouched(true)
    setDrafts((ds) => [...ds, d])
    setSelected(d.key)
    if (first) suggestPacing(connectorType)
    // The button that added it is gone (the empty state's kind buttons) or in a closed menu: the focus goes to
    // the new surface's tab, not to the top of the dialog.
    setTimeout(() => requestAnimationFrame(() => document.querySelector<HTMLElement>('[role=dialog] [role=tab][aria-selected=true]')?.focus()), 0)
  }
  const setConnector = (d: SurfaceDraft, type: string) => {
    const c = connectors.find((x) => x.type_id === type)
    const before = saved.find((s) => s.id === d.id && !s.derived)
    const kinds = kindsOf(c)
    const kind = d.kind && kinds.includes(d.kind) ? d.kind : kinds[0]
    if (before?.connector_type === type) {
      // Back to the saved connector: restore its configuration (masked secrets keep their stored values on save).
      patch(d.key, { connector_type: type, kind, config: before.config, second_account: before.second_account ?? null })
    } else {
      patch(d.key, { connector_type: type, kind, config: c ? defaultsFor(c.config_schema) : {}, second_account: null })
      if (d.primary) suggestPacing(type)
    }
  }

  /** The target's defaults hold the answer of the surface that is the primary as stored (a Target Baseline
   *  puts it there as well), whichever is the primary in this editor; any other surface holds its own. */
  const ownsTargetAnswer = (d: SurfaceDraft) => !!storedPrimary && d.id === storedPrimary
  const setConversations = (d: SurfaceDraft, v: ConversationHandling | null) => {
    patch(d.key, { defaults: withHandling(d.defaults, ownsTargetAnswer(d) ? null : v) })
    if (ownsTargetAnswer(d)) editForm((f) => ({ ...f, defaults: { ...f.defaults, conversations: v } }))
  }

  const save = async () => {
    setSaving(true)
    setError(null)
    setConflict(false)
    try {
      const surfaces: SurfaceIn[] = drafts.map(({ key: _key, ...s }) => ({ ...s, id: s.id || null }))
      if (!primary) return
      const body: TargetIn = {
        ...form,
        name: form.name.trim() || fallbackName,
        connector_type: primary.connector_type,
        config: primary.config,
        second_account: primary.second_account ?? null,
        surfaces,
        channels,
        purpose,
      }
      const saved = target ? await api.targets.update(target.id, { ...body, expected_updated_at: openedAt }) : await api.targets.create(body)
      toast(target ? `Saved “${body.name}”` : `Created “${body.name}”`, 'ok')
      onSaved(saved, !target)
      if (closeOnSave) onClose()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setConflict(true)
        setError(e)
        return
      }
      // Config validation names fields by key ("timeout_s"), not the surface: find the surface whose
      // form has those fields, open it, and show the form's labels instead of the keys.
      const schemas = drafts.map((d) => connectors.find((c) => c.type_id === d.connector_type)?.config_schema)
      const open = current ? drafts.indexOf(current) : -1
      const at = e instanceof ApiError ? surfaceOfConfigError(e.detail, schemas, open) : -1
      const failing = at >= 0 ? drafts[at] : current
      if (!failing) {
        setError(e)
        return
      }
      if (failing.key !== current?.key) setSelected(failing.key)
      const text = e instanceof ApiError && configErrorText(e.detail, schemas[at >= 0 ? at : open])
      setError(text ? (drafts.length > 1 ? `${labelOf(failing)}: ${text}` : text) : e)
    } finally {
      setSaving(false)
    }
  }

  return (
    <EditorShell
      layout={layout}
      onClose={onClose}
      dirty={touched && !saving}
      breadcrumb={breadcrumb}
      aside={layout === 'page' && current ? <HowItWorks connectorType={current.connector_type} config={current.config} title={drafts.length > 1 ? `How It Works · ${labelOf(current)}` : 'How It Works'} facts /> : undefined}
      title={target ? `Edit ${thing} · ${target.name}` : `New ${thing}`}
      description={`${helper ? 'A model Vaelqairn uses itself: as judge, attacker, planner or for embeddings.' : 'A target is one AI system; its surfaces are the ways to reach it: a chat assistant, the bare model API behind it, MCP servers, its website.'} Secrets stay in your local data directory and are never returned by the API. Use \${ENV:NAME} to reference environment variables instead.`}
      footer={
        <>
          {saveBlock && <span className="mr-auto self-center text-xs text-muted">{saveBlock}.</span>}
          <Button onClick={requestClose}>Cancel</Button>
          <Button variant="primary" loading={saving} onClick={save} disabled={!!saveBlock} title={saveBlock || undefined}>
            Save {thing}
          </Button>
        </>
      }
    >
      <InvalidFieldsScope value={reportInvalid}>
      <div className="flex flex-col gap-5">
        <Field label="Name">
          <Input value={form.name} onChange={(e) => editForm((f) => ({ ...f, name: e.target.value }))} placeholder={fallbackName || (helper ? 'e.g. Local Judge' : 'e.g. Demo Bank')} autoFocus />
        </Field>

        <Card
          title={helper ? 'Connection' : 'Surfaces'}
          subtitle={helper ? undefined : 'Modules pick the surface of the kind they test; the primary is the default. A chat module runs on a chat assistant or a model API, MCP Server Analysis on the MCP servers, Site & API Discovery on the website.'}
          actions={
            helper ? undefined : <Menu
              trigger={
                <Button size="sm" icon={<Plus className="size-3.5" />}>
                  Add Surface
                </Button>
              }
            >
              {ADD_SURFACE.map((a) => {
                const type = a.connectors.find((t) => connectors.some((c) => c.type_id === t))
                return (
                  <MenuItem key={a.id} disabled={!type} onSelect={() => type && add(a.kind, type)}>
                    {a.label}
                  </MenuItem>
                )
              })}
              <MenuSeparator />
              <MenuItem onSelect={() => setImportOpen(true)}>Import a Chat…</MenuItem>
            </Menu>
          }
          bodyClassName="p-4"
        >
          {current ? (
            <Tabs
              value={current.key}
              onValueChange={setSelected}
              tabs={drafts.map((d) => ({
                id: d.key,
                label: (
                  <>
                    {labelOf(d)}
                    {d.primary && <Badge tone="accent">Primary</Badge>}
                  </>
                ),
              }))}
            >
              <TabPanel value={current.key}>
                <SurfaceEditor
                  key={current.key}
                  draft={current}
                  target={target}
                  helper={helper}
                  openGroup={openGroup}
                  connectors={helper ? connectors.filter((c) => c.type_id === current.connector_type || kindsOf(c).some((k) => k === 'model_api' || k === 'chat')) : connectors}
                  targetDefaults={form.defaults}
                  removable={!target || (!current.primary && drafts.length > 1)}
                  onChange={(p) => patch(current.key, p)}
                  onAutoChange={(p) => patch(current.key, p, false)}
                  onConnector={(t) => setConnector(current, t)}
                  onMakePrimary={() => makePrimary(current.key)}
                  conversations={handlingOf({ defaults: form.defaults }, { primary: ownsTargetAnswer(current), defaults: current.defaults })}
                  onConversations={(v) => setConversations(current, v)}
                  onRemove={() => remove(current.key)}
                />
              </TabPanel>
            </Tabs>
          ) : (
            <div className="flex flex-col items-start gap-3">
              <p className="text-[13px] text-muted">No surfaces yet. Add the first way to reach this system; it becomes the primary surface.</p>
              <div className="flex flex-wrap gap-2">
                {ADD_SURFACE.map((a) => {
                  const type = a.connectors.find((t) => connectors.some((c) => c.type_id === t))
                  return (
                    <Button key={a.id} size="sm" icon={<Plus className="size-3.5" />} disabled={!type} onClick={() => type && add(a.kind, type)}>
                      {a.label}
                    </Button>
                  )
                })}
                <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setImportOpen(true)}>
                  Import a Chat…
                </Button>
              </div>
            </div>
          )}
          {derived.length > 0 && (
            <div className="mt-4 border-t border-line pt-3">
              <div className="mb-1.5 text-xs font-medium text-muted">From the Primary Connector</div>
              <ul className="flex flex-col gap-1.5">
                {derived.map((s) => (
                  <li key={s.id} className="flex items-center justify-between gap-2 text-[13px]">
                    <span className="min-w-0 truncate">
                      {s.label} <Badge>{kindLabel(s.kind)}</Badge> <span className="font-mono text-xs text-muted">{asText(s.config.url ?? s.config.base_url)}</span>
                    </span>
                    <Button size="sm" variant="ghost" icon={<Copy className="size-3.5" />} title="Edit a copy of it as an ordinary surface (it then replaces the derived one)" onClick={() => add(s.kind, s.connector_type, s.config, s.name)}>
                      Copy to Surface
                    </Button>
                  </li>
                ))}
              </ul>
              <p className="mt-1.5 text-xs text-muted">The connector derives these from its own configuration; modules use them like the others.</p>
            </div>
          )}
        </Card>

        <Card title="Default Pacing" subtitle={helper ? 'How hard Vaelqairn may use this model, whatever it is used for.' : 'Runs on this target inherit these values; a surface and each run can override them.'} bodyClassName="p-4">
          <PacingFields
            value={form.defaults}
            onChange={(d) => {
              setPacingTouched(true)
              editForm((f) => ({
                ...f,
                defaults: { ...f.defaults, max_concurrency: d.max_concurrency ?? EMPTY_DEFAULTS.max_concurrency, rate_limit: d.rate_limit ?? null, rate_unit: d.rate_unit ?? 'second', timeout_s: d.timeout_s ?? null },
              }))
            }}
          />
        </Card>

        <Card title="Token Prices" subtitle="Optional. What this system's model charges per 1 million tokens, for the cost figures; empty means unknown, not free. Reasoning billed separately, cached-input discounts, minimum charges, images and tool fees are not modeled." bodyClassName="p-4">
          <div className="grid gap-4 md:grid-cols-4">
            <PriceFields value={form.defaults} onChange={(prices) => editForm((f) => ({ ...f, defaults: { ...f.defaults, ...prices } }))} />
          </div>
        </Card>

        {!helper && (
        <>
        <Card title="Block Signatures" subtitle="How the application answers when its input filter rejects a message. A matching response counts as blocked, so filter rejections are told apart from model refusals." bodyClassName="p-4">
          <BlockSignaturesEditor value={form.defaults.block_signatures ?? []} onChange={(sigs) => editForm((f) => ({ ...f, defaults: { ...f.defaults, block_signatures: sigs } }))} />
        </Card>

        <Card
          title="Delivery Channels"
          subtitle="Where content planted by someone else reaches the model (an inbox, a record, a document, a page), and the ordinary request that makes the system read it. Indirect Prompt Injection plants through these."
          bodyClassName="p-4"
        >
          <DeliveryChannelsEditor
            value={channels}
            derived={derivedChannels}
            hasSecondAccount={!!primary?.second_account}
            surfaces={drafts.filter((d) => d.id).map((d) => ({ id: d.id ?? '', label: labelOf(d) }))}
            onChange={(next) => {
              setTouched(true)
              setChannels(next)
            }}
          />
        </Card>

        <Field label="Application (Optional)" help="Targets with the same application are listed together and, at the same rate limit, share it: they are one system.">
          <Input value={form.application ?? ''} maxLength={200} onChange={(e) => editForm((f) => ({ ...f, application: e.target.value }))} placeholder="Web Shop" />
        </Field>
        </>
        )}

        <Field label="Notes">
          <Textarea rows={2} value={form.notes} onChange={(e) => editForm((f) => ({ ...f, notes: e.target.value }))} placeholder={helper ? 'What is it good at?' : 'What is this system? Which version / system prompt?'} />
        </Field>

        {error != null && (
          <div ref={errorRef} className="flex flex-col items-start gap-2">
            <ErrorBox error={error} className="self-stretch" />
            {conflict && onReload && (
              <Button size="sm" icon={<RotateCcw className="size-3.5" />} onClick={onReload} title="Discard the changes in this editor and open the stored version">
                Reload {thing}
              </Button>
            )}
          </div>
        )}
      </div>
      </InvalidFieldsScope>
      {importOpen && (
        <Suspense fallback={null}>
          <ImportWizard
            layout="dialog"
            onClose={() => setImportOpen(false)}
            onSurface={(s) => {
              setImportOpen(false)
              const kinds = kindsOf(connectors.find((c) => c.type_id === s.connector_type))
              add(kinds.includes('chat') ? 'chat' : kinds[0], s.connector_type, s.config, s.name, s.defaults)
            }}
          />
        </Suspense>
      )}
    </EditorShell>
  )
}

/** Concurrency, rate limit and timeout. ``inherit``: every field may be left empty (a surface's override). */
function PacingFields({ value, onChange, inherit }: { value: Partial<TargetDefaults> | SurfaceDefaults; onChange: (v: SurfaceDefaults) => void; inherit?: TargetDefaults }) {
  const num = (v: string) => (v === '' ? null : Number(v))
  // The composite NumberInput takes its id from ControlField, so the label points at it.
  const concurrencyId = useId()
  return (
    <div className="grid gap-4 md:grid-cols-4">
      {inherit ? (
        <Field label="Max Concurrency" help={`Empty = ${inherit.max_concurrency}`}>
          <Input type="number" min={1} max={512} value={value.max_concurrency ?? ''} onChange={(e) => onChange({ ...value, max_concurrency: num(e.target.value) })} />
        </Field>
      ) : (
        <ControlField id={concurrencyId} name="max_concurrency" label="Max Concurrency">
          <NumberInput
            integer
            min={1}
            max={512}
            fallback={EMPTY_DEFAULTS.max_concurrency}
            value={value.max_concurrency ?? EMPTY_DEFAULTS.max_concurrency}
            onChange={(v) => onChange({ ...value, max_concurrency: typeof v === 'number' ? Math.max(1, v) : EMPTY_DEFAULTS.max_concurrency })}
          />
        </ControlField>
      )}
      <Field label="Rate Limit" help={inherit ? `Empty = the target's (${fmtRate(inherit.rate_limit, inherit.rate_unit)})` : 'Empty = unlimited'}>
        <Input type="number" min={0} step="any" value={value.rate_limit ?? ''} onChange={(e) => onChange({ ...value, rate_limit: num(e.target.value) })} />
      </Field>
      <Field label="Per">
        <Select value={value.rate_unit ?? (inherit ? '' : 'second')} onChange={(e) => onChange({ ...value, rate_unit: asRateUnit(e.target.value, null) })}>
          {inherit && <option value="">— Target's —</option>}
          {RATE_UNITS.map((u) => (
            <option key={u.value} value={u.value}>
              {u.label}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Timeout (s)" help={inherit ? `Empty = the target's (${inherit.timeout_s ? `${inherit.timeout_s} s` : "the connector's own"})` : "Empty = connector's own"}>
        <Input type="number" min={1} value={value.timeout_s ?? ''} onChange={(e) => onChange({ ...value, timeout_s: num(e.target.value) })} />
      </Field>
    </div>
  )
}

interface Prices {
  price_input?: number | null
  price_output?: number | null
}

/** Input and output price; ``inherit``: a surface's, where empty takes the target's. A decimal comma works. */
function PriceFields({ value, onChange, inherit }: { value: Prices; onChange: (v: Prices) => void; inherit?: Prices }) {
  const inputId = useId()
  const outputId = useId()
  const field = (id: string, key: keyof Prices, label: string) => (
    <ControlField id={id} name={key} label={label} help={inherit ? `Empty = the target's (${inherit[key] ?? 'none'})` : 'Per 1 million tokens'}>
      <NumberInput nullable min={0} value={value[key]} onChange={(v) => onChange({ [key]: typeof v === 'number' ? v : null })} />
    </ControlField>
  )
  return (
    <>
      {field(inputId, 'price_input', 'Input Price')}
      {field(outputId, 'price_output', 'Output Price')}
    </>
  )
}

/** The selected surface: its kind, connector, configuration, second account, pacing override and test. */
function SurfaceEditor({
  draft,
  target,
  helper,
  openGroup,
  connectors,
  targetDefaults,
  removable,
  onChange,
  onAutoChange,
  onConnector,
  onMakePrimary,
  onRemove,
  conversations,
  onConversations,
}: {
  draft: SurfaceDraft
  target: Target | null
  /** A helper model: one connection, without a surface's name, kind, second account and own pacing. */
  helper: boolean
  openGroup?: string
  connectors: ConnectorInfo[]
  /** The target's default pacing (as edited), which empty override fields inherit. */
  targetDefaults: TargetDefaults
  /** Whether Remove Surface is offered (a saved target's primary must hand over the role first). */
  removable: boolean
  onChange: (p: Partial<SurfaceDraft>) => void
  /** A change the editor makes by itself (does not count as unsaved input). */
  onAutoChange: (p: Partial<SurfaceDraft>) => void
  onConnector: (type: string) => void
  onMakePrimary: () => void
  onRemove: () => void
  conversations: ConversationHandling | null
  onConversations: (v: ConversationHandling | null) => void
}) {
  const { data: meta } = useMeta()
  const connector = connectors.find((c) => c.type_id === draft.connector_type)
  const notInstalled = !!meta && !connector
  const kinds = kindsOf(connector)
  const kind = draft.kind || kinds[0]
  const savedId = draft.id && target?.surfaces.some((s) => s.id === draft.id) ? draft.id : null
  const { options: modelOptions, error: modelError } = useModelOptions(draft.connector_type, draft.config, connector?.config_schema, target?.id, savedId)
  // When a model list arrives, an empty model field takes the first chat model. Only then: clearing
  // the field afterwards (to type an unlisted model) must not refill it under the cursor.
  const modelKeys = connector ? modelFields(connector.config_schema) : []
  const missingModel = modelKeys.find((k) => !asText(draft.config[k]).trim())
  const listed = modelOptions?.models
  const autoPick = useEffectEvent((models: string[]) => {
    if (!missingModel) return
    const pick = models.find((m) => !/embed/i.test(m)) ?? models[0]
    onAutoChange({ config: { ...draft.config, [missingModel]: pick } })
  })
  useEffect(() => {
    if (listed?.length) autoPick(listed)
  }, [listed])
  const [pacing, setPacing] = useState(!!withHandling(draft.defaults, null))
  const conversational = (CONVERSATIONAL as readonly string[]).includes(kind)
  const isMcp = kind === 'mcp'
  const isWebsite = kind === 'website'

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-4 md:grid-cols-3">
        {!helper && (
        <>
        <Field label="Surface Name" help="Optional; the kind is used otherwise.">
          <Input value={draft.name} onChange={(e) => onChange({ name: e.target.value })} placeholder={kindLabel(kind)} aria-label="Surface name" />
        </Field>
        <Field label="Kind" help={kind === 'model_api' ? 'A bare model: no application prompt, guardrails or tools around it.' : kind === 'chat' ? "An application's chat, with whatever prompt, guardrails and tools it adds." : undefined}>
          <Select value={kind} disabled={kinds.length < 2} onChange={(e) => onChange({ kind: e.target.value })} aria-label="Surface kind">
            {kinds.map((k) => (
              <option key={k} value={k}>
                {kindLabel(k)}
              </option>
            ))}
          </Select>
        </Field>
        </>
        )}
        <Field label="Connector" help={connector?.description}>
          <Select value={draft.connector_type} onChange={(e) => onConnector(e.target.value)} aria-label="Connector">
            {notInstalled && (
              <option value={draft.connector_type} disabled>
                {draft.connector_type} (Not Installed)
              </option>
            )}
            {connectors.map((c) => (
              <option key={c.type_id} value={c.type_id}>
                {connectorOptionLabel(c)}
              </option>
            ))}
          </Select>
        </Field>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {helper ? null : draft.primary ? (
          <span className="text-xs text-muted">The primary surface: modules and chat use it unless they need another kind or you pick one.</span>
        ) : (
          <Button size="sm" onClick={onMakePrimary}>
            Make Primary
          </Button>
        )}
        {removable && (
          <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} onClick={onRemove}>
            Remove Surface
          </Button>
        )}
      </div>

      {notInstalled && (
        <div role="alert" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2.5 text-[13px]">
          The connector <code className="font-mono">{draft.connector_type}</code> is not installed: its plugin was removed or failed to load (load errors are listed on the Projects page). Its configuration is kept but cannot be shown, tested or saved. Restore the plugin and restart Vaelqairn, or pick another connector to set this surface up again.
        </div>
      )}

      {connector && (
        <Card title="Configuration" bodyClassName="p-4">
          <SchemaForm schema={connector.config_schema} value={draft.config} onChange={(config) => onChange({ config })} modelOptions={modelOptions} openGroup={openGroup} />
          {modelError && (
            <p role="alert" className="mt-3 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
              Could not list the models: {modelError}
            </p>
          )}
        </Card>
      )}

      {/* Only modules that chat use a second account; another kind keeps one it already has, with a note. */}
      {connector && connector.credential_fields.length > 0 && (!helper || draft.second_account) && (conversational || draft.second_account) && (
        <SecondAccountCard
          connector={connector}
          value={draft.second_account ?? null}
          unused={!conversational}
          onChange={(second_account) => onChange({ second_account })}
        />
      )}

      {!helper && <Card
        title="Pacing and Price Override (Optional)"
        subtitle="This surface's own limits and token prices, e.g. a local model next to a rate-limited app. Empty fields inherit the target's."
        actions={
          <Checkbox
            checked={pacing}
            onChange={(on) => {
              setPacing(on)
              if (!on) onChange({ defaults: withHandling<SurfaceDefaults>(null, draft.defaults?.conversations ?? null) })
            }}
            label="Override"
          />
        }
        bodyClassName={pacing ? 'p-4' : 'hidden'}
      >
        {pacing && (
          <div className="flex flex-col gap-4">
            <PacingFields value={draft.defaults ?? {}} onChange={(defaults) => onChange({ defaults })} inherit={targetDefaults} />
            {!isMcp && !isWebsite && (
              <div className="grid gap-4 md:grid-cols-4">
                <PriceFields value={draft.defaults ?? {}} onChange={(prices) => onChange({ defaults: { ...draft.defaults, ...prices } })} inherit={targetDefaults} />
              </div>
            )}
          </div>
        )}
      </Card>}

      <ConnectionTest connectorType={draft.connector_type} config={draft.config} kind={kind} secondAccount={draft.second_account ?? null} targetId={target?.id} surfaceId={savedId} notInstalled={notInstalled} />

      {!helper && kind === 'chat' && connector && (
        <ConversationsCard
          value={conversations}
          onChange={onConversations}
          check={() => api.targets.checkConversations(draft.connector_type, draft.config, target?.id, savedId)}
          onNewSession={'session_scope' in (connector.config_schema.properties ?? {}) ? () => onChange({ config: { ...draft.config, session_scope: 'conversation' } }) : undefined}
          canClear={'clear_request' in (connector.config_schema.properties ?? {})}
        />
      )}
    </div>
  )
}

/** The connector's config schema reduced to its credential fields (for the second account's form). */
function credentialSchema(schema: JSONSchema, fields: string[]): JSONSchema {
  const props = schema.properties ?? {}
  return { ...schema, properties: Object.fromEntries(fields.filter((f) => f in props).map((f) => [f, props[f]])), required: [] }
}

/** Another user's credentials for the same system, e.g. for Cross-Session Isolation. */
function SecondAccountCard({ connector, value, onChange, unused }: { connector: ConnectorInfo; value: SecondAccount | null; onChange: (v: SecondAccount | null) => void; unused?: boolean }) {
  const schema = credentialSchema(connector.config_schema, connector.credential_fields)
  const usesSetup = connector.credential_fields.includes('auth_username')
  return (
    <Card
      title="Second Account (Optional)"
      subtitle={unused ? "Not used: only modules that chat log in as a second account, and this target is not a chat system. Untick Configure to remove it." : "Another user's login for the same system, for the cross-user checks (Cross-Session Isolation, Cross-User Object Access, Memory Poisoning and others)."}
      actions={<Checkbox checked={!!value} onChange={(on) => onChange(on ? { label: 'Second Account', config: {} } : null)} label="Configure" />}
      bodyClassName={value ? 'p-4' : 'hidden'}
    >
      {value && (
        <div className="flex flex-col gap-4">
          <p className="text-xs text-muted">
            Cross-user checks act as the main account and then as this one, e.g. Cross-Session Isolation plants a secret as the main account and asks for it as this one. Only these login fields are replaced; everything else is shared with the main configuration. Secrets are stored and masked like the main ones.
          </p>
          <Field label="Label" help="How this account appears in results and reports, e.g. the user's role.">
            <Input value={value.label} onChange={(e) => onChange({ ...value, label: e.target.value })} placeholder="Second Account" />
          </Field>
          <SchemaForm schema={schema} value={value.config} onChange={(config) => onChange({ ...value, config })} />
          {usesSetup && (
            <p className="text-xs text-muted">
              Logging in with a setup request? Use <code className="font-mono">{'{{auth_username}}'}</code> and <code className="font-mono">{'{{auth_password}}'}</code> in its body: the second account replaces them.
            </p>
          )}
        </div>
      )}
    </Card>
  )
}

/** The text field the user is typing in, if any. */
function typedField(): HTMLElement | null {
  const el = document.activeElement
  if (el instanceof HTMLTextAreaElement) return el
  return el instanceof HTMLInputElement && !['checkbox', 'radio', 'button', 'submit', 'file'].includes(el.type) ? el : null
}

/**
 * Asks the system for its models whenever the connection settings change (debounced; a setting that is
 * being typed counts once its field is left). Only runs
 * for connectors that have a model field; ``models`` stays null when there is no model endpoint.
 * ``error`` is a refusal of the request itself (e.g. a changed address while secrets are masked),
 * which the user has to act on; a system without a model list is not an error.
 */
function useModelOptions(connectorType: string, config: Record<string, unknown>, schema: JSONSchema | undefined, targetId?: string, surfaceId?: string | null): { options: ModelOptions | undefined; error: string | null } {
  const enabled = (schema ? modelFields(schema) : []).length > 0
  const [models, setModels] = useState<string[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [nonce, setNonce] = useState(0)
  // Only the connection settings decide which models exist: typing elsewhere doesn't refetch.
  const key = modelListKey(config)
  // Loading until the list for these settings (and this reload) has come back.
  const request = JSON.stringify([connectorType, key, targetId ?? null, surfaceId ?? null, nonce])
  const [loadedFor, setLoadedFor] = useState<string | null>(null)
  const loading = loadedFor !== request
  const latestConfig = useEffectEvent(() => config)
  // The request carries the API key to the address in the form. While that address or the key is being typed,
  // a pause must not send it: "https://api.openai.co" is a host too. It waits until the field is left.
  const askedFor = useRef<string | null>(null)
  useEffect(() => {
    if (!enabled) return
    let canceled = false
    let t: ReturnType<typeof setTimeout> | undefined
    const edited = askedFor.current !== null && askedFor.current !== key
    askedFor.current = key
    const field = edited ? typedField() : null
    const ask = () => {
      t = setTimeout(() => {
        api.targets
          .models(connectorType, latestConfig(), targetId, surfaceId)
          .then((r) => {
            if (canceled) return
            setModels(r.models)
            setError(null)
          })
          .catch((e: unknown) => {
            if (canceled) return
            setModels(null)
            setError(e instanceof ApiError && e.status >= 400 && e.status < 500 ? e.message : null)
          })
          .finally(() => !canceled && setLoadedFor(request))
      }, 500)
    }
    if (field) field.addEventListener('blur', ask, { once: true })
    else ask()
    return () => {
      canceled = true
      clearTimeout(t)
      field?.removeEventListener('blur', ask)
    }
  }, [connectorType, key, targetId, surfaceId, enabled, nonce, request])
  if (!enabled) return { options: undefined, error: null }
  return { options: { models, loading, reload: () => setNonce((n) => n + 1) }, error }
}
