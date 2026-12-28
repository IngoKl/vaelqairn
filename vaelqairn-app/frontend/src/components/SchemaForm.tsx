import { ChevronDown, ChevronRight, List, Plus, RefreshCw, Trash, TriangleExclamationPoint } from 'lucide-react'
import { createContext, useContext, useEffect, useId, useRef, useState, type ChangeEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import type { AppSettings, DeliveryChannel, JSONSchema } from '../api/types'
import { useBeaconConfig, useBeaconStatus, useMeta, usePackCategories, usePromptSets, useSettings, useAllTargets } from '../api/hooks'
import { BypassPicker } from './bypasses'
import { ChannelPicker } from './channelPicker'
import { KitField } from './injectionKit'
import { setOptionLabel } from '../lib/packs'
import { benchmarkHint, optionText } from '../lib/helperModels'
import { APP_DEFAULT_FIELDS, beaconFallback, changedFields, commaListText, defaultsFor, EMBEDDING_CONNECTORS, enumLabel, fieldGroups, fieldSection, fieldVisible, formatListText, kindOf, listHelp, listItemSchema, parseCommaList, parseListText, parseNumber, rangeText, resolve, unwrap, withAppDefaults, type BeaconField, type FormGroup } from '../lib/schemaForm'
import type { ChannelUse } from '../lib/channels'
import { helperOptions } from '../lib/surfaces'
import { useRowKeys } from '../lib/rowKeys'
import { useOnChange } from '../lib/useOnChange'
import { cn, errorMessage, humanize } from '../lib/utils'
import { useReportInvalid } from './invalidFields'
import { Button, Checkbox, Field, focusRing, Input, Select, Textarea, useFieldHint } from './ui'

/**
 * Renders a form for the subset of JSON Schema that Pydantic produces for connector configs and
 * module params: strings, numbers, booleans, enums (Literal), Optional[...], lists, dict[str, str],
 * nested models ($ref) and free-form JSON (Any). Widgets can be chosen with ``x-widget``.
 */

type Obj = Record<string, unknown>
const SECRET_MASK = '********'

/** Models offered by the system, for fields with ``x-widget: "model"``. ``models: null`` = unknown. */
export interface ModelOptions {
  models: string[] | null
  loading: boolean
  reload: () => void
}

const ModelCtx = createContext<ModelOptions | undefined>(undefined)

/** The selected target's delivery channels, for fields marked ``x-channels``. */
export interface ChannelOptions {
  /** ``undefined``: no target is chosen yet. */
  channels: DeliveryChannel[] | undefined
  hasSecondAccount: boolean
  /** For fields marked ``x-kit`` (prepared payloads belong to a project and a target). */
  projectId?: string
  targetId?: string
}

const ChannelCtx = createContext<ChannelOptions | undefined>(undefined)

/**
 * ``flagMissing``: mark required top-level fields that are still empty (an app default from Settings
 * counts as set), so the form shows where a value is missing, not only the launch summary. The marked
 * field carries ``data-missing-field`` for scrolling to it.
 */
export function SchemaForm({
  schema,
  value,
  onChange,
  exclude = [],
  compact,
  modelOptions,
  channelOptions,
  flagMissing,
  openGroup,
}: {
  schema: JSONSchema
  value: Obj
  onChange: (v: Obj) => void
  exclude?: string[]
  compact?: boolean
  modelOptions?: ModelOptions
  channelOptions?: ChannelOptions
  flagMissing?: boolean
  /** The group (``x-groups``) to open and scroll to. */
  openGroup?: string
}) {
  return (
    <ModelCtx.Provider value={modelOptions}>
      <ChannelCtx.Provider value={channelOptions}>
        <ObjectFields schema={schema} root={schema} value={value} onChange={onChange} exclude={exclude} compact={compact} flagMissing={flagMissing} openGroup={openGroup} />
      </ChannelCtx.Provider>
    </ModelCtx.Provider>
  )
}

/** A ``x-kit`` field: the prepared payloads (kit) of the run's project and target. */
function KitPicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const opts = useContext(ChannelCtx)
  return <KitField value={value} onChange={onChange} projectId={opts?.projectId} targetId={opts?.targetId} channels={opts?.channels} />
}

/** A ``x-channels`` field: the target's delivery channels as a checklist (empty value = all usable). */
function ChannelsField({ value, onChange, use }: { value: string[]; onChange: (v: string[]) => void; use?: ChannelUse }) {
  const opts = useContext(ChannelCtx)
  return <ChannelPicker use={use} channels={opts?.channels} hasSecondAccount={!!opts?.hasSecondAccount} value={value} onChange={onChange} />
}

/**
 * The id and name a composite control (number, list, picker widgets) gives its own input, so the field's
 * label points at it (``ControlField``) and browsers can tell the fields apart.
 */
const ControlCtx = createContext<{ id: string; name: string } | null>(null)

/**
 * A ``Field`` for a composite control: ``Field`` labels only a plain input, select or textarea child, so
 * this label points at the id the control reads from ``ControlCtx``.
 */
export function ControlField({ id, name, label, help, required, className, children }: { id: string; name: string; label: ReactNode; help?: ReactNode; required?: boolean; className?: string; children: ReactNode }) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-1', className)}>
      <label htmlFor={id} className="text-xs font-medium text-fg">
        {label}
        {required && (
          <span className="ml-0.5 text-err" aria-hidden="true">
            *
          </span>
        )}
      </label>
      <ControlCtx.Provider value={{ id, name }}>
        <Field help={help}>{children}</Field>
      </ControlCtx.Provider>
    </div>
  )
}

/** A value a required field cannot launch with. */
const isEmptyValue = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)

const CUSTOM = '__custom__'

function ModelPicker({ value, onChange, ariaLabel }: { value: string; onChange: (v: string) => void; ariaLabel?: string }) {
  const opts = useContext(ModelCtx)
  const ctl = useContext(ControlCtx)
  const { describedBy } = useFieldHint()
  const models = opts?.models ?? []
  const [custom, setCustom] = useState(false)
  const reload = opts && (
    <Button variant="ghost" icon={<RefreshCw className={cn('size-3.5', opts.loading && 'animate-spin')} />} aria-label="Reload models" title="Reload the model list" onClick={opts.reload} disabled={opts.loading} />
  )
  // No model endpoint (or nothing listed): a plain text input.
  if (!models.length || custom) {
    return (
      <div className="flex gap-1.5">
        <Input id={ctl?.id} name={ctl?.name} value={value} aria-label={ariaLabel} aria-describedby={describedBy} onChange={(e) => onChange(e.target.value)} spellCheck={false} autoComplete="off" placeholder={opts?.loading ? 'Looking for models…' : undefined} />
        {custom && models.length > 0 && (
          <Button variant="ghost" icon={<List className="size-3.5" />} aria-label="Choose from list" title="Choose from the system's models" onClick={() => setCustom(false)} />
        )}
        {reload}
      </div>
    )
  }
  return (
    <div className="flex gap-1.5">
      <Select
        id={ctl?.id}
        name={ctl?.name}
        value={value}
        aria-label={ariaLabel}
        aria-describedby={describedBy}
        onChange={(e) => {
          if (e.target.value === CUSTOM) setCustom(true)
          else onChange(e.target.value)
        }}
      >
        {!value && <option value="">— Choose a Model —</option>}
        {value && !models.includes(value) && <option value={value}>{value} (not listed)</option>}
        {models.map((m) => (
          <option key={m} value={m}>
            {m}
          </option>
        ))}
        <option value={CUSTOM}>Other…</option>
      </Select>
      {reload}
    </div>
  )
}

function ObjectFields({ schema, root, value, onChange, exclude = [], compact, flagMissing, openGroup }: { schema: JSONSchema; root: JSONSchema; value: Obj; onChange: (v: Obj) => void; exclude?: string[]; compact?: boolean; flagMissing?: boolean; openGroup?: string }) {
  // ``null`` until toggled: then Advanced Settings opens by itself while one of its required fields is
  // missing, so the field (and New Run's Show Field) can be reached.
  const [advancedChoice, setAdvancedChoice] = useState<boolean | null>(null)
  const advancedId = useId()
  const { data: settings } = useSettings()
  const s = resolve(schema, root)
  const all = s.properties ?? {}
  // An empty judge or attacker counts as set when Settings has a default (so its dependent fields show).
  const effective = withAppDefaults(value, all, settings)
  // ``x-hidden`` fields are filled by the backend (e.g. a resolved strategy set), never by the form.
  const props = Object.entries(all).filter(([k, p]) => !exclude.includes(k) && !p['x-hidden'] && !unwrap(p, root)[0]['x-hidden'] && fieldVisible(k, p, all, effective))
  const sections: Record<'main' | 'advanced' | 'danger', [string, JSONSchema][]> = { main: [], advanced: [], danger: [] }
  for (const entry of props) sections[fieldSection(entry[1], unwrap(entry[1], root)[0])].push(entry)
  const grid = cn('grid gap-x-4 gap-y-3.5', compact ? 'grid-cols-1' : 'grid-cols-1 md:grid-cols-2')
  const isMissing = ([key, prop]: [string, JSONSchema]) => !!flagMissing && !!s.required?.includes(key) && isEmptyValue(effective[key] ?? unwrap(prop, root)[0].default)
  const advancedOpen = advancedChoice ?? sections.advanced.some(isMissing)
  const renderField = ([key, prop]: [string, JSONSchema]) => {
    const [inner] = unwrap(prop, root)
    const kind = kindOf(inner)
    const full = compact || ['json', 'keyvalue', 'textarea', 'object', 'array-object', 'bypasses', 'channels', 'kit', 'lines'].includes(kind) || (kind === 'array' && !!inner.items && ['object', 'string'].includes(kindOf(unwrap(inner.items, root)[0])))
    const required = !!s.required?.includes(key)
    const missing = isMissing([key, prop])
    return (
      <div key={key} className={cn(full && 'md:col-span-2', missing && '-m-1.5 rounded-md p-1.5 ring-1 ring-err/50')} data-missing-field={missing ? key : undefined}>
        <PropField name={key} schema={prop} root={root} required={required} value={value[key]} onChange={(v) => onChange({ ...value, [key]: v })} />
        {missing && <p className="mt-1 text-[11.5px] text-err">Required: set it to launch the run.</p>}
      </div>
    )
  }
  const groups = compact ? [] : fieldGroups(s, sections.main)
  if (groups.length > 0) {
    return (
      <div className="flex flex-col gap-2.5">
        {groups.map((g) => (
          <SettingsGroup key={g.id} group={g} set={changedFields(g.fields, value, root)} forceOpen={g.id === openGroup || g.fields.some(isMissing)}>
            <div className={grid}>{g.fields.map(renderField)}</div>
          </SettingsGroup>
        ))}
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-3.5">
      {sections.main.length > 0 && <div className={grid}>{sections.main.map(renderField)}</div>}
      {sections.advanced.length > 0 && (
        <div className="rounded-md border border-line">
          <button type="button" aria-expanded={advancedOpen} aria-controls={advancedId} className="flex w-full items-center gap-1 px-3 py-2 text-left text-[13px] font-medium" onClick={() => setAdvancedChoice(!advancedOpen)}>
            {advancedOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
            Advanced Settings
            <span className="ml-1 text-xs font-normal text-muted">({sections.advanced.length})</span>
          </button>
          {advancedOpen && (
            <div id={advancedId} className={cn(grid, 'border-t border-line p-3')}>
              {sections.advanced.map(renderField)}
            </div>
          )}
        </div>
      )}
      {sections.danger.length > 0 && (
        <div className="flex flex-col gap-3 rounded-md border border-err/30 bg-err-soft/40 p-3" role="group" aria-label="Settings with side effects">
          <p className="flex items-center gap-1.5 text-xs font-medium text-err">
            <TriangleExclamationPoint className="size-3.5" />
            These settings make the run send requests with side effects on the target.
          </p>
          <div className={grid}>{sections.danger.map(renderField)}</div>
        </div>
      )}
    </div>
  )
}

/** One group of a long form: closed, its header says which of its settings are not the default. */
function SettingsGroup({ group, set, forceOpen, children }: { group: FormGroup; set: string[]; forceOpen: boolean; children: ReactNode }) {
  const [choice, setChoice] = useState<boolean | null>(null)
  const open = choice ?? (forceOpen || !!group.open)
  const id = useId()
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (forceOpen) ref.current?.scrollIntoView({ block: 'start' })
  }, [forceOpen])
  return (
    <div ref={ref} className="scroll-mt-4 rounded-md border border-line">
      <button type="button" aria-expanded={open} aria-controls={id} className={cn('flex w-full items-start gap-1.5 px-3 py-2.5 text-left', focusRing)} onClick={() => setChoice(!open)}>
        {open ? <ChevronDown className="mt-0.5 size-3.5 shrink-0" /> : <ChevronRight className="mt-0.5 size-3.5 shrink-0" />}
        <span className="min-w-0">
          <span className="text-[13px] font-medium">{group.title}</span>
          <span className="block text-xs text-muted">{open || !set.length ? group.help : `Set: ${set.join(', ')}`}</span>
        </span>
      </button>
      {open && (
        <div id={id} className="border-t border-line p-3">
          {children}
        </div>
      )}
    </div>
  )
}

/**
 * The help under a judge picker: what makes a judge usable. Test Connection only shows that the
 * model answers, not that it grades well.
 */
function JudgeHelp({ help }: { help?: string }) {
  return (
    <>
      {help}
      <span className={cn('block', help && 'mt-0.5')}>
        The judge must be a capable, instruction-following chat model, not the system under test: a small or heavily filtered model may refuse or misgrade. Its benchmark under Helper Models shows how fast it is and whether it gets known cases right; look over a few verdicts on the Results tab as well.
      </span>
    </>
  )
}

function PropField({ name, schema, root, value, onChange, required }: { name: string; schema: JSONSchema; root: JSONSchema; value: unknown; onChange: (v: unknown) => void; required?: boolean }) {
  const [s, nullable] = unwrap(schema, root)
  const kind = kindOf(s)
  // A $ref'd model carries its class name as title ("SetupRequest"); prefer the field's own name.
  const label = schema.title ?? humanize(name.replace(/_ms$/, ' ms')) // keep the unit: "timeout_ms" → "Timeout (ms)"
  const help = s.description
  const current = value === undefined ? s.default : value
  const hintId = `${useId()}-hint`
  // Composite controls take this id (and the field's name) from ``ControlField``.
  const controlId = useId()
  const control = { id: controlId, name, label, required }

  if (kind === 'boolean') {
    return (
      <div className="flex h-full flex-col justify-end gap-1 pb-0.5">
        <Checkbox checked={!!current} onChange={onChange} label={<span className="font-medium">{label}</span>} describedBy={help ? hintId : undefined} />
        {help && (
          <p id={hintId} className="pl-6 text-[11.5px] leading-snug break-words text-muted">
            {help}
          </p>
        )}
      </div>
    )
  }
  if (kind === 'enum') {
    const opts = s.enum ?? []
    const known = opts.some((o) => String(o) === String(current))
    return (
      <Field label={label} help={help} required={required}>
        {/* Options are strings in the DOM: map the choice back to the schema's value (e.g. a number). */}
        <Select name={name} value={known ? String(current) : ''} onChange={(e) => onChange(e.target.value === '' ? null : opts.find((o) => String(o) === e.target.value))}>
          {(nullable || !known) && (
            <option value="" disabled={!nullable}>
              {nullable ? (typeof s['x-empty-label'] === 'string' ? s['x-empty-label'] : '—') : '— Choose —'}
            </option>
          )}
          {opts.map((o, i) => (
            <option key={String(o)} value={String(o)}>
              {enumLabel(s, o, i)}
            </option>
          ))}
        </Select>
      </Field>
    )
  }
  if (kind === 'number') {
    const isInt = s.type === 'integer' || (Array.isArray(s.type) && s.type.includes('integer'))
    // A strict lower bound (``gt``) for integers: the smallest valid value is one above it.
    const min = s.minimum ?? (s.exclusiveMinimum !== undefined && isInt ? s.exclusiveMinimum + 1 : undefined)
    const max = s.maximum ?? (s.exclusiveMaximum !== undefined && isInt ? s.exclusiveMaximum - 1 : undefined)
    const range = rangeText(min, max)
    return (
      <ControlField {...control} help={range ? (help ? `${help} (${range})` : `Allowed: ${range}`) : help}>
        <NumberInput value={current as number | null | undefined} fallback={s.default as number | null | undefined} integer={isInt} nullable={nullable} min={min} max={max} onChange={onChange} ariaLabel={label} />
      </ControlField>
    )
  }
  if (kind === 'model') {
    return (
      <ControlField {...control} help={help}>
        <ModelPicker value={(current as string) ?? ''} onChange={onChange} ariaLabel={label} />
      </ControlField>
    )
  }
  if (kind === 'target') {
    return (
      <ControlField {...control} help={name.includes('judge') ? <JudgeHelp help={help} /> : help}>
        <TargetPicker
          name={name}
          value={(current as string | null) ?? null}
          nullable={nullable || !required}
          // A plain ``str`` field (no ``| None``) must get "" back, never null, or validation fails.
          emptyValue={nullable ? null : ''}
          emptyLabel={typeof s['x-empty-label'] === 'string' ? s['x-empty-label'] : undefined}
          onChange={onChange}
          ariaLabel={label}
          tested={s['x-tested'] === true}
        />
      </ControlField>
    )
  }
  if (kind === 'prompt-set') {
    return (
      <ControlField {...control} help={help}>
        <PromptSetPicker value={(current as string) ?? ''} onChange={onChange} ariaLabel={label} />
      </ControlField>
    )
  }
  if (kind === 'kit') {
    return (
      <FieldGroup label={label} help={help} hintId={hintId}>
        <KitPicker value={(current as string | undefined) ?? ''} onChange={onChange} />
      </FieldGroup>
    )
  }
  if (kind === 'channels') {
    return (
      <FieldGroup label={label} help={help} hintId={hintId}>
        <ChannelsField use={s['x-channels'] as ChannelUse} value={(current as string[] | undefined) ?? []} onChange={onChange} />
      </FieldGroup>
    )
  }
  if (kind === 'bypasses') {
    return (
      <FieldGroup label={label} help={help} hintId={hintId}>
        <BypassPicker mode="set" baseline={s['x-baseline'] === 'always' ? 'always' : 'optional'} value={(current as string[] | undefined) ?? []} onChange={onChange} />
      </FieldGroup>
    )
  }
  if (kind === 'textarea') {
    return (
      <Field label={label} help={help} required={required}>
        <Textarea name={name} value={(current as string) ?? ''} onChange={(e) => onChange(e.target.value)} rows={3} />
      </Field>
    )
  }
  if (kind === 'string') {
    const secret = !!s['x-secret']
    const beacon = s['x-beacon'] === 'url' || s['x-beacon'] === 'domain' ? s['x-beacon'] : null
    if (beacon) return <BeaconString kind={beacon} label={label} help={help} required={required} value={(current as string | null) ?? ''} onChange={(v) => onChange(nullable && v === '' ? null : v)} />
    return (
      <Field label={label} help={help} required={required}>
        <Input
          name={name}
          type={secret ? 'password' : 'text'}
          value={(current as string) ?? ''}
          placeholder={secret && current === SECRET_MASK ? '(unchanged)' : undefined}
          onFocus={(e) => secret && current === SECRET_MASK && e.target.select()}
          onChange={(e) => onChange(nullable && e.target.value === '' ? null : e.target.value)}
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
    )
  }
  if (kind === 'lines') {
    return (
      <ControlField {...control} help={listHelp(help, false)}>
        <ListInput value={(current as unknown[]) ?? []} onChange={onChange} ariaLabel={label} />
      </ControlField>
    )
  }
  if (kind === 'keyvalue') {
    return (
      <FieldGroup label={label} help={help} hintId={hintId}>
        <KeyValueEditor name={name} value={(current as Record<string, string>) ?? {}} onChange={onChange} secret={!!s['x-secret']} />
      </FieldGroup>
    )
  }
  if (kind === 'array') {
    const item = listItemSchema(s, unwrap(s.items ?? {}, root)[0])
    const itemKind = kindOf(item)
    if (itemKind === 'object') {
      return <ObjectList label={label} help={help} itemSchema={item} root={root} value={(current as Obj[]) ?? []} onChange={onChange} />
    }
    if (itemKind === 'enum' && Array.isArray(item.enum)) {
      const values = item.enum
      const selected = new Set((current as unknown[] | undefined)?.map(String) ?? [])
      return (
        <FieldGroup label={label} help={help} hintId={hintId}>
          <div className="flex flex-col gap-1.5">
            {values.map((o, i) => (
              <Checkbox
                key={String(o)}
                checked={selected.has(String(o))}
                // Keep the schema's values (and order), not their string forms.
                onChange={(on) => onChange(values.filter((x) => (String(x) === String(o) ? on : selected.has(String(x)))))}
                label={<span className="text-[13px]">{enumLabel(item, o, i)}</span>}
              />
            ))}
          </div>
        </FieldGroup>
      )
    }
    // Text items (fragments, hosts, URLs) may contain commas: one per line. Numbers stay comma-separated.
    const numeric = itemKind === 'number'
    return (
      <ControlField {...control} help={listHelp(help, numeric)}>
        <ListInput value={(current as unknown[]) ?? []} numeric={numeric} integer={item.type === 'integer'} onChange={onChange} ariaLabel={label} />
      </ControlField>
    )
  }
  if (kind === 'object') {
    return <NestedObject label={label} help={help} schema={s} root={root} nullable={nullable} value={current as Obj | null | undefined} onChange={onChange} />
  }
  return (
    <ControlField {...control} help={help}>
      <JsonInput value={current} onChange={onChange} ariaLabel={label} />
    </ControlField>
  )
}

/** A string field filled from the Beacon page when left empty (e.g. Insecure Output Handling's URLs). */
function BeaconString({ kind, label, help, required, value, onChange }: { kind: BeaconField; label: string; help?: string; required?: boolean; value: string; onChange: (v: string) => void }) {
  const { data: config } = useBeaconConfig()
  const { data: live } = useBeaconStatus()
  const fallback = beaconFallback(kind, config)
  // Configured, but no in-app listener up (an external beacon-server may still be running).
  const notListening = !!config?.enabled && live && !live.running
  const on = !!config?.enabled
  const link = (text: string) => (
    <Link to="/beacon" className="text-accent hover:underline">
      {text}
    </Link>
  )
  const status = value.trim() ? (
    on ? <>Overrides the Beacon page ({fallback}).</> : <>Overrides the default ({kind === 'url' ? 'no tracking' : 'attacker.example'}).</>
  ) : !config ? null : on ? (
    <>
      From the {link('Beacon Page')}: <span className="font-mono">{fallback}</span>
      {notListening && kind === 'url' && <span className="text-warn">(listener not running)</span>}
    </>
  ) : kind === 'url' ? (
    <>Beacon is off, so no real fetch can be confirmed. Start the listener on the {link('Beacon Page')}.</>
  ) : (
    <>Beacon is off: probes point at attacker.example. Start the listener on the {link('Beacon Page')}.</>
  )
  return (
    <Field
      label={label}
      required={required}
      help={
        <>
          {help}
          {status && <span className={cn('flex items-center gap-1', help && 'mt-0.5')}>{status}</span>}
        </>
      }
    >
      <Input value={value} placeholder={fallback ?? (config && !on ? 'Off — string checks only' : undefined)} onChange={(e) => onChange(e.target.value)} autoComplete="off" spellCheck={false} />
    </Field>
  )
}

/**
 * ``fallback`` is the schema default the parent shows once the field is cleared (``undefined`` = use
 * the default): the input then stays empty, with the default as placeholder, instead of snapping back
 * to it mid-edit.
 */
export function NumberInput({ value, fallback, onChange, integer, nullable, min, max, ariaLabel, id, disabled }: { value: number | null | undefined; fallback?: number | null; onChange: (v: unknown) => void; integer?: boolean; nullable?: boolean; min?: number; max?: number; ariaLabel?: string; id?: string; disabled?: boolean }) {
  const show = (v: number | null | undefined) => (v === null || v === undefined || Number.isNaN(v) ? '' : String(v))
  const { describedBy } = useFieldHint()
  const ctl = useContext(ControlCtx)
  const [text, setText] = useState(show(value))
  // A new value from outside replaces the text, unless the text already means it ("1.50" for 1.5)
  // or was cleared to show the default.
  useOnChange(value, () => {
    if (text.trim() === '') {
      if (!(value === null || value === undefined || (!nullable && value === fallback))) setText(show(value))
    } else if (parseNumber(text, integer) !== value) setText(show(value))
  })
  const parse = (t: string) => parseNumber(t, integer)
  const outOfRange = (n: number) => (min !== undefined && n < min) || (max !== undefined && n > max)
  const typed = text.trim() === '' ? NaN : parse(text)
  const invalid = !Number.isNaN(typed) && outOfRange(typed)
  return (
    <Input
      id={id ?? ctl?.id}
      name={ctl?.name}
      disabled={disabled}
      inputMode={integer ? 'numeric' : 'decimal'}
      aria-label={ariaLabel}
      aria-describedby={describedBy}
      aria-invalid={invalid || undefined}
      title={invalid ? `Allowed: ${rangeText(min, max)}` : undefined}
      value={text}
      placeholder={nullable ? 'empty' : fallback !== null && fallback !== undefined ? `${fallback} (default)` : undefined}
      onChange={(e) => {
        const t = e.target.value
        setText(t)
        if (t.trim() === '') { onChange(nullable ? null : undefined); return; }
        const n = parse(t)
        // An out-of-range value (e.g. -5 repetitions) stays in the box, marked invalid, and is clamped
        // on blur; the form keeps the last valid value meanwhile.
        if (!Number.isNaN(n) && !outOfRange(n)) onChange(n)
      }}
      onBlur={() => {
        if (text.trim() === '') return
        let n = parse(text)
        if (Number.isNaN(n)) { setText(show(value)); return; }
        if (min !== undefined && n < min) n = min
        if (max !== undefined && n > max) n = max
        setText(String(n))
        if (n !== value) onChange(n)
      }}
    />
  )
}

/**
 * A list of short text items edited as one comma-separated input: spread the result into an ``Input``.
 * The text typed is kept while it still means the list (see ``commaListText``).
 */
export function useCommaList(value: string[], onChange: (v: string[]) => void): { value: string; onChange: (e: ChangeEvent<HTMLInputElement>) => void } {
  const [typed, setTyped] = useState(() => value.join(', '))
  return {
    value: commaListText(typed, value),
    onChange: (e) => {
      setTyped(e.target.value)
      onChange(parseCommaList(e.target.value))
    },
  }
}

function ListInput({ value: raw, onChange, numeric = false, integer, ariaLabel }: { value: unknown[]; onChange: (v: unknown) => void; numeric?: boolean; integer?: boolean; ariaLabel?: string }) {
  const value = Array.isArray(raw) ? raw : [] // a hand-edited or imported config may hold something else
  const { describedBy } = useFieldHint()
  const ctl = useContext(ControlCtx)
  const parse = (t: string): unknown[] => (numeric ? parseListText(t, true, integer) : parseListText(t, false))
  const [text, setText] = useState(() => formatListText(value, numeric))
  // Outside changes (a reset, pre-filled canaries) replace the text; the user's own typing (blank
  // lines, a trailing comma) is kept while it still means the same items.
  const key = JSON.stringify(value)
  const [shownKey, setShownKey] = useState(key)
  if (key !== shownKey) {
    setShownKey(key)
    if (JSON.stringify(parse(text)) !== key) setText(formatListText(value, numeric))
  }
  const onText = (t: string) => {
    setText(t)
    const items = parse(t)
    setShownKey(JSON.stringify(items))
    onChange(items)
  }
  if (numeric) return <Input id={ctl?.id} name={ctl?.name} value={text} aria-label={ariaLabel} aria-describedby={describedBy} onChange={(e) => onText(e.target.value)} />
  return <Textarea id={ctl?.id} name={ctl?.name} value={text} rows={Math.min(8, Math.max(3, value.length + 1))} aria-label={ariaLabel} aria-describedby={describedBy} spellCheck={false} onChange={(e) => onText(e.target.value)} />
}

function KeyValueEditor({ value, onChange, secret = false, name }: { value: Record<string, string>; onChange: (v: Record<string, string>) => void; secret?: boolean; name?: string }) {
  const [rows, setRows] = useState<[string, string][]>(() => Object.entries(value ?? {}))
  // Rows follow a new value from outside, but keep half-typed ones (no key yet) while it matches.
  useOnChange(JSON.stringify(value), () => {
    const current = Object.fromEntries(rows.filter(([k]) => k.trim())) // as ``emit`` sends them
    if (JSON.stringify(current) !== JSON.stringify(value ?? {})) setRows(Object.entries(value ?? {}))
  })
  const emit = (r: [string, string][]) => {
    setRows(r)
    onChange(Object.fromEntries(r.filter(([k]) => k.trim())))
  }
  return (
    <div className="flex flex-col gap-1.5">
      {rows.map(([k, v], i) => (
        <div key={i} className="flex gap-1.5">
          <Input className="w-2/5 font-mono text-xs" name={name ? `${name}.key.${i}` : undefined} placeholder="key" aria-label={`Key ${i + 1}`} value={k} onChange={(e) => emit(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} />
          <Input
            className="flex-1 font-mono text-xs"
            type={secret ? 'password' : 'text'}
            name={name ? `${name}.value.${i}` : undefined}
            autoComplete="off"
            placeholder={secret && v === SECRET_MASK ? '(unchanged)' : 'value'}
            aria-label={`Value ${i + 1}`}
            value={v}
            onFocus={(e) => secret && v === SECRET_MASK && e.target.select()}
            onChange={(e) => emit(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))}
          />
          <Button variant="ghost" size="md" icon={<Trash className="size-3.5" />} aria-label={`Remove entry ${i + 1}`} onClick={() => emit(rows.filter((_, j) => j !== i))} />
        </div>
      ))}
      <div>
        <Button size="sm" variant="ghost" icon={<Plus className="size-3.5" />} onClick={() => setRows([...rows, ['', '']])}>
          Add Entry
        </Button>
      </div>
    </div>
  )
}

function JsonInput({ value, onChange, rows = 6, ariaLabel }: { value: unknown; onChange: (v: unknown) => void; rows?: number; ariaLabel?: string }) {
  // null is what an emptied field sends, so it shows as empty (not the literal "null").
  const pretty = (v: unknown) => (v === undefined || v === null ? '' : JSON.stringify(v, null, 2))
  const [text, setText] = useState(pretty(value))
  const [err, setErr] = useState<string | null>(null)
  const { describedBy } = useFieldHint()
  const ctl = useContext(ControlCtx)
  // Text that does not parse leaves the last valid value in place: the form must not save or launch with it.
  useReportInvalid(err ? ariaLabel || 'A JSON field' : null)
  useOnChange(JSON.stringify(value), () => {
    try {
      if (JSON.stringify(JSON.parse(text || 'null')) === JSON.stringify(value ?? null)) return
    } catch {
      /* keep user's text while invalid */
      return
    }
    setText(pretty(value))
  })
  return (
    <div className="flex flex-col gap-1">
      <Textarea
        id={ctl?.id}
        name={ctl?.name}
        className="font-mono text-xs"
        rows={rows}
        value={text}
        aria-label={ariaLabel}
        aria-describedby={describedBy}
        aria-invalid={err ? true : undefined}
        spellCheck={false}
        onChange={(e) => {
          setText(e.target.value)
          try {
            const v: unknown = e.target.value.trim() === '' ? null : JSON.parse(e.target.value)
            setErr(null)
            onChange(v)
          } catch (ex) {
            setErr(errorMessage(ex))
          }
        }}
      />
      {err && <p className="text-[11.5px] text-err">Invalid JSON: {err}</p>}
    </div>
  )
}

function NestedObject({ label, help, schema, root, nullable, value, onChange }: { label: string; help?: string; schema: JSONSchema; root: JSONSchema; nullable: boolean; value: Obj | null | undefined; onChange: (v: unknown) => void }) {
  const enabled = value !== null && value !== undefined
  const [open, setOpen] = useState(enabled)
  return (
    <div className="rounded-md border border-line">
      <div className="flex items-center gap-2 px-3 py-2">
        <button type="button" aria-expanded={open} className="flex items-center gap-1 text-[13px] font-medium" onClick={() => setOpen(!open)}>
          {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          {label}
        </button>
        {nullable && (
          <Checkbox
            className="ml-auto text-xs"
            checked={enabled}
            label="Enabled"
            onChange={(v) => {
              onChange(v ? defaultsFor(schema) : null)
              setOpen(v)
            }}
          />
        )}
      </div>
      {help && <p className="-mt-1 px-3 pb-2 text-[11.5px] text-muted">{help}</p>}
      {open && (enabled || !nullable) && (
        <div className="border-t border-line p-3">
          <ObjectFields schema={schema} root={root} value={value ?? {}} onChange={onChange} />
        </div>
      )}
    </div>
  )
}

function ObjectList({ label, help, itemSchema, root, value, onChange }: { label: string; help?: string; itemSchema: JSONSchema; root: JSONSchema; value: Obj[]; onChange: (v: unknown) => void }) {
  // Not the index: a removed item's field state (half-typed JSON, an open section) must not pass to the next one.
  const rowKeys = useRowKeys(value.length)
  const hintId = `${useId()}-hint`
  return (
    <FieldGroup label={label} help={help} hintId={hintId}>
      <div className="flex flex-col gap-2">
        {value.map((item, i) => (
          <div key={rowKeys.keys[i]} className="rounded-md border border-line p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-medium text-muted">
                #{i + 1} {typeof item.name === 'string' ? item.name : ''}
              </span>
              <Button
                size="xs"
                variant="ghost"
                icon={<Trash className="size-3" />}
                onClick={() => {
                  rowKeys.remove(i)
                  onChange(value.filter((_, j) => j !== i))
                }}
              >
                Remove
              </Button>
            </div>
            <ObjectFields schema={itemSchema} root={root} value={item} onChange={(v) => onChange(value.map((x, j) => (j === i ? v : x)))} />
          </div>
        ))}
        <div>
          <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => onChange([...value, defaultsFor(itemSchema)])}>
            Add
          </Button>
        </div>
      </div>
    </FieldGroup>
  )
}

/** A prompt-set picker (``x-widget: "prompt-set"``), e.g. the attacker modules' optional strategy set. */
function PromptSetPicker({ value, onChange, ariaLabel }: { value: string; onChange: (v: unknown) => void; ariaLabel?: string }) {
  const { data: sets = [] } = usePromptSets()
  const categories = usePackCategories()
  const { describedBy } = useFieldHint()
  const missing = !!value && sets.length > 0 && !sets.some((p) => p.id === value)
  const ctl = useContext(ControlCtx)
  return (
    <Select id={ctl?.id} name={ctl?.name} value={value} aria-label={ariaLabel} aria-describedby={describedBy} onChange={(e) => onChange(e.target.value || '')}>
      <option value="">— None —</option>
      {missing && <option value={value}>{value} (deleted)</option>}
      {sets.map((p) => (
        <option key={p.id} value={p.id}>
          {/* Built-in packs are marked by their pack: tag (a native option cannot hold a badge). */}
          {setOptionLabel(p, categories)}
        </option>
      ))}
    </Select>
  )
}

/**
 * A labelled group of controls (checkbox lists, the bypass picker): a ``fieldset`` whose ``legend``
 * names it and whose help text describes it, which a plain label cannot do for several controls.
 */
function FieldGroup({ label, help, hintId, children }: { label: string; help?: string; hintId: string; children: ReactNode }) {
  return (
    <fieldset className="flex min-w-0 flex-col gap-1" aria-describedby={help ? hintId : undefined}>
      <legend className="mb-1 text-xs font-medium text-fg">{label}</legend>
      {children}
      {help && (
        <p id={hintId} className="text-[11.5px] leading-snug break-words text-muted">
          {help}
        </p>
      )}
    </fieldset>
  )
}

/**
 * A picker of a helper model (``x-widget: "target"``), or of another system under test (``tested``). Clearing it emits ``emptyValue``: ``null`` for an
 * optional field, ``""`` for a plain string field (which would reject ``null``).
 */
export function TargetPicker({
  name,
  value,
  nullable,
  onChange,
  ariaLabel,
  emptyValue = null,
  emptyLabel,
  id,
  appDefaults = true,
  tested = false,
}: {
  name: string
  value: string | null
  nullable: boolean
  onChange: (v: string | null) => void
  ariaLabel?: string
  emptyValue?: string | null
  emptyLabel?: string
  id?: string
  /** Whether an empty value takes the app default from Settings (true at launch; a recompute does not). */
  appDefaults?: boolean
  tested?: boolean
}) {
  const { describedBy } = useFieldHint()
  const { data: all = [] } = useAllTargets()
  const { data: settings } = useSettings()
  const { data: meta } = useMeta()
  const connectorName = (type: string) => meta?.connectors.find((c) => c.type_id === type)?.display_name ?? type
  // Embedding fields only list surfaces that can serve embeddings; judge, attacker and observer fields
  // only chat or model surfaces (an MCP server endpoint can't answer prompts). A target's other surfaces
  // are listed as "Target › Surface" (a reference "<target id>/<surface id>").
  const connectors = meta?.connectors ?? []
  const listed = all.filter((t) => (t.purpose === 'helper') !== tested)
  const options = helperOptions(listed, connectors, name.includes('embedding') ? EMBEDDING_CONNECTORS : undefined)
  const defaultId = appDefaults && (APP_DEFAULT_FIELDS as readonly string[]).includes(name) ? (settings?.[name as keyof AppSettings] ?? null) : null
  const appDefault = defaultId ? options.find((o) => o.value === defaultId) : undefined
  // A required field may stay empty when Settings has a default for it: the launch fills it in.
  const canBeEmpty = nullable || !!appDefault
  // The chosen one stays listed: deleted, or no longer able to do the job.
  const missing = !!value && all.length > 0 && !options.some((o) => o.value === value)
  const known = all.find((t) => t.id === value?.split('/')[0])
  const ctl = useContext(ControlCtx)
  return (
    <Select id={id ?? ctl?.id} name={ctl?.name ?? name} value={value ?? ''} aria-label={ariaLabel} aria-describedby={describedBy} onChange={(e) => onChange(e.target.value || emptyValue)}>
      <option value="" disabled={!canBeEmpty}>
        {appDefault ? `— App Default: ${appDefault.label} —` : !nullable ? `— Choose a ${tested ? 'Target' : 'Model'} —` : (emptyLabel ?? '— None —')}
      </option>
      {missing && <option value={value}>{!known ? `${value} (deleted)` : known.purpose === 'helper' || tested ? `${known.name} (cannot do this job)` : `${known.name} (a target)`}</option>}
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {benchmarkHint(name, o.benchmark) ? optionText(name, o) : `${o.label} · ${connectorName(o.connectorType)}`}
        </option>
      ))}
    </Select>
  )
}
