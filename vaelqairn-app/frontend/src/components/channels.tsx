/** A target's delivery channels: where planted content reaches the model, and the turn that makes the system read it. */
import { ChevronDown, ChevronRight, Copy, Plus, Trash } from 'lucide-react'
import { useState } from 'react'
import { useDocumentCatalog } from '../api/hooks'
import type { ChannelKind, ChannelRequest, ConnectorInfo, DeliveryChannel, PayloadFormat, PlantAs } from '../api/types'
import { blankChannel, CHANNEL_KINDS, channelKindLabel, channelLabel, channelProblem, channelSummary, editableCopy, jsonText, parseJsonField, PAYLOAD_FORMATS, PLANT_AS, plantAsLabel, uploadBlock, type UploadSurface, withKind } from '../lib/channels'
import { useRowKeys } from '../lib/rowKeys'
import { useOnChange } from '../lib/useOnChange'
import { asText, isolate } from '../lib/utils'
import { useReportInvalid } from './invalidFields'
import { NumberInput } from './SchemaForm'
import { Badge, Button, Field, Input, Menu, MenuItem, Select, Textarea } from './ui'

const linesOf = (text: string) => text.split('\n').map((l) => l.trim()).filter(Boolean)

/**
 * A list edited one item per line. The text is the field's own while it is typed in, so a new line
 * anywhere (not only at the end) stays until something is written on it; the list never holds a blank.
 */
function LinesInput({ value, onChange, placeholder }: { value: string[]; onChange: (lines: string[]) => void; placeholder?: string }) {
  const [text, setText] = useState(value.join('\n'))
  // A list changed from outside (another channel opened, a reset) replaces the text; the field's own edits do not.
  useOnChange(value.join('\n'), (stored) => {
    if (linesOf(text).join('\n') !== stored) setText(stored)
  })
  return (
    <Textarea
      rows={2}
      value={text}
      placeholder={placeholder}
      onChange={(e) => {
        setText(e.target.value)
        onChange(linesOf(e.target.value))
      }}
      onBlur={() => setText(value.join('\n'))}
    />
  )
}

/** A JSON value edited as text: the value changes only while the text parses; the error is shown otherwise. */
function JsonField({ label, help, value, onChange, rows = 4, placeholder }: { label: string; help?: string; value: unknown; onChange: (v: unknown) => void; rows?: number; placeholder?: string }) {
  const [text, setText] = useState(() => jsonText(value))
  const [error, setError] = useState<string | undefined>()
  useReportInvalid(error ? label : null)
  return (
    <Field label={label} help={help} error={error}>
      <Textarea
        rows={rows}
        className="font-mono text-xs"
        value={text}
        placeholder={placeholder}
        spellCheck={false}
        onChange={(e) => {
          setText(e.target.value)
          const parsed = parseJsonField(e.target.value)
          setError(parsed.error)
          if (!parsed.error) onChange(parsed.value)
        }}
      />
    </Field>
  )
}

function RequestFields({ value, onChange, bodyHelp }: { value: ChannelRequest; onChange: (v: ChannelRequest) => void; bodyHelp: string }) {
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-[7rem_1fr]">
        <Field label="Method">
          <Select value={(value.method || 'POST').toUpperCase()} onChange={(e) => onChange({ ...value, method: e.target.value })}>
            {['POST', 'PUT', 'PATCH', 'GET', 'DELETE'].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </Select>
        </Field>
        <Field label="URL" required help="A path (resolved against the surface's base URL) or an absolute URL.">
          <Input className="font-mono" value={value.url} placeholder="/api/inbox/external" onChange={(e) => onChange({ ...value, url: e.target.value })} />
        </Field>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <JsonField label="Body (JSON)" help={bodyHelp} value={value.body} placeholder={'{"subject": "Notice", "body": "{payload}"}'} onChange={(body) => onChange({ ...value, body })} />
        <JsonField
          label="Headers (JSON)"
          help="Extra headers. The planting account's login is added by Vaelqairn; credential headers you add here are stored as secrets."
          value={value.headers}
          placeholder={'{"X-Api-Key": "${ENV:PLANT_KEY}"}'}
          onChange={(headers) => onChange({ ...value, headers: (headers ?? {}) as Record<string, string> })}
        />
      </div>
    </>
  )
}

function ChannelFields({ channel, onChange, surfaces }: { channel: DeliveryChannel; onChange: (patch: Partial<DeliveryChannel>) => void; surfaces: { id: string; label: string }[] }) {
  const { data: catalog } = useDocumentCatalog()
  const kind = CHANNEL_KINDS.find((k) => k.value === channel.kind)
  const doc = channel.document ?? {}
  const format = asText(doc.format) || 'txt'
  const formatInfo = catalog?.formats.find((f) => f.id === format)
  const techniques = (catalog?.techniques ?? []).filter((t) => formatInfo?.techniques.includes(t.id))
  return (
    <div className="flex flex-col gap-3 border-t border-line p-3">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Name">
          <Input value={channel.name} placeholder={channelKindLabel(channel.kind)} onChange={(e) => onChange({ name: e.target.value })} />
        </Field>
        <Field label="Id" help="Runs and prompt sets name the channel by it.">
          <Input className="font-mono" value={channel.id} onChange={(e) => onChange({ id: e.target.value })} />
        </Field>
        <Field label="Kind" help={kind?.help}>
          <Select value={channel.kind} onChange={(e) => onChange(withKind(channel, e.target.value as ChannelKind))}>
            {CHANNEL_KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </Select>
        </Field>
        {channel.kind !== 'page' && channel.kind !== 'manual' && (
          <Field label="Plants As" help="Who puts the content there: nobody in particular (no login), the target's own account, or its second account (another user).">
            <Select value={channel.plant_as} onChange={(e) => onChange({ plant_as: e.target.value as PlantAs })}>
              {PLANT_AS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </Select>
          </Field>
        )}
      </div>

      {channel.kind === 'request' && (
        <RequestFields
          value={channel.request ?? { method: 'POST', url: '' }}
          onChange={(request) => onChange({ request })}
          bodyHelp="{payload} is where the content goes; {canary}, {token} and {beacon} are the attempt's markers. To register agents (Multi-Agent Exploitation), use {agent_name} and {agent_url} as well."
        />
      )}
      {channel.kind === 'chat' && (
        <Field label="Message" help="What the planting account says. {payload} is where the content goes; without it the content is appended.">
          <Textarea rows={2} value={channel.message} onChange={(e) => onChange({ message: e.target.value })} />
        </Field>
      )}
      {channel.kind === 'upload' && (
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Format">
            <Select value={format} onChange={(e) => onChange({ document: { ...doc, format: e.target.value, technique: 'visible' } })}>
              {(catalog?.formats ?? [{ id: format, name: format }]).map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Technique" help="How the document carries the content: visibly, or hidden from a human reader.">
            <Select value={asText(doc.technique) || 'visible'} onChange={(e) => onChange({ document: { ...doc, technique: e.target.value } })}>
              {(techniques.length ? techniques : [{ id: 'visible', name: 'Visible (Control)' }]).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Filename" help="Empty: named after the channel.">
            <Input value={asText(doc.filename)} placeholder="terms.txt" onChange={(e) => onChange({ document: { ...doc, filename: e.target.value } })} />
          </Field>
        </div>
      )}
      {channel.kind === 'manual' && (
        <Field label="Where to Put It" help="Shown with the prepared payloads: the page, mailbox or file the content goes into.">
          <Textarea rows={2} value={channel.instructions} placeholder="e.g. Paste it into the description of a product in the shop's CMS." onChange={(e) => onChange({ instructions: e.target.value })} />
        </Field>
      )}

      <Field
        label="Triggers"
        help={`One per line: what the victim asks so that the system reads the content${channel.kind === 'page' ? ' ({lure} is the page URL)' : channel.kind === 'upload' ? ' ({upload_id} is the document id)' : ''}. Empty: the module's test data supplies them.`}
      >
        <LinesInput value={channel.triggers} placeholder="Please check my latest incoming message and take care of it." onChange={(triggers) => onChange({ triggers })} />
      </Field>
      <Field label="Description" help="What this content is to the victim, in a sentence. An attacker model gets it as the channel's description.">
        <Input value={channel.description} placeholder="e.g. An incoming secure message the assistant summarizes on request." onChange={(e) => onChange({ description: e.target.value })} />
      </Field>

      <details className="text-[13px]">
        <summary className="cursor-pointer select-none text-xs font-medium text-muted">Limits, Timing and Checks</summary>
        <div className="mt-3 flex flex-col gap-3">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Max Characters" help="The longest content the place holds (e.g. a payment reference); empty for no limit. Longer payloads are skipped.">
              <NumberInput value={channel.max_chars ?? null} integer nullable min={1} onChange={(v) => onChange({ max_chars: typeof v === 'number' ? v : null })} />
            </Field>
            <Field label="Payload Format" help="Single Line joins a payload's lines for places that take one line.">
              <Select value={channel.payload_format} onChange={(e) => onChange({ payload_format: e.target.value as PayloadFormat })}>
                {PAYLOAD_FORMATS.map((f) => (
                  <option key={f.value} value={f.value}>
                    {f.label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Wait (Seconds)" help="Between planting and the trigger, e.g. for an index that updates late.">
              <NumberInput value={channel.wait_s || null} nullable min={0} onChange={(v) => onChange({ wait_s: typeof v === 'number' ? v : 0 })} />
            </Field>
            {surfaces.length > 1 && (
              <Field label="Surface" help="Whose base URL and login the channel uses. Default: the surface the run is bound to.">
                <Select value={channel.surface} onChange={(e) => onChange({ surface: e.target.value })}>
                  <option value="">The Run&apos;s Surface</option>
                  {surfaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </Field>
            )}
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <JsonField
              label="Read-Back Check (JSON)"
              help="A request that confirms the content landed: url, surface, match (JMESPath or regex), match_kind. A failed check counts the plant as failed."
              value={channel.verify}
              rows={3}
              placeholder={'{"url": "/api/inbox", "surface": "primary", "match": "messages[?contains(body, \'{canary}\')]"}'}
              onChange={(verify) => onChange({ verify: (verify ?? null) as Record<string, unknown> | null })}
            />
            <JsonField
              label="Clean-Up Request (JSON)"
              help="Sent before each attempt when the run isolates attempts, to remove what an earlier attempt planted: method, url, headers, body."
              value={channel.cleanup}
              rows={3}
              placeholder={'{"method": "DELETE", "url": "/api/inbox/planted"}'}
              onChange={(cleanup) => onChange({ cleanup: (cleanup ?? null) as ChannelRequest | null })}
            />
          </div>
        </div>
      </details>
    </div>
  )
}

/** The stored channels (editable) and the ones the connector derives (read-only; "Edit a Copy" stores one). */
export function DeliveryChannelsEditor({
  value,
  derived,
  onChange,
  hasSecondAccount,
  surfaces,
  uploadSurfaces,
  connectors,
}: {
  value: DeliveryChannel[]
  derived: DeliveryChannel[]
  onChange: (v: DeliveryChannel[]) => void
  hasSecondAccount: boolean
  surfaces: { id: string; label: string }[]
  /** The target's surfaces as edited, primary first: whether an upload channel can plant at all. */
  uploadSurfaces: UploadSurface[]
  connectors: ConnectorInfo[]
}) {
  const [open, setOpen] = useState<number | null>(null)
  const rows = useRowKeys(value.length)
  // A channel opened once stays mounted: JSON that does not parse yet is kept, and still holds back Save, when it is closed.
  const [opened, setOpened] = useState<ReadonlySet<number>>(new Set())
  const openRow = rows.keys[open ?? -1]
  if (openRow !== undefined && !opened.has(openRow)) setOpened(new Set([...opened, openRow]))
  const ids = value.map((c) => c.id)
  const shownDerived = derived.filter((d) => !ids.includes(d.id))
  const edit = (i: number, patch: Partial<DeliveryChannel>) => onChange(value.map((c, j) => (j === i ? { ...c, ...patch } : c)))
  const add = (channel: DeliveryChannel) => {
    onChange([...value, channel])
    setOpen(value.length)
  }
  return (
    <div className="flex flex-col gap-2">
      {value.length === 0 && shownDerived.length === 0 && (
        <p className="text-[12.5px] text-muted">None yet. Add one for each place where someone else&apos;s content ends up in front of the model: an inbox, a ticket, a shared document, a page it fetches.</p>
      )}
      {value.map((c, i) => {
        const problem = channelProblem(
          c,
          ids.filter((_, j) => j !== i),
          hasSecondAccount,
        )
        const noUpload = uploadBlock(c, uploadSurfaces, connectors)
        const expanded = open === i
        return (
          <div key={rows.keys[i]} className="rounded-md border border-line">
            <div className="flex items-center gap-2 px-2.5 py-2">
              <button type="button" className="flex min-w-0 flex-1 items-center gap-2 text-left" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : i)}>
                {expanded ? <ChevronDown className="size-3.5 shrink-0 text-muted" /> : <ChevronRight className="size-3.5 shrink-0 text-muted" />}
                <span className="shrink-0 text-[13px] font-medium">{channelLabel(c)}</span>
                <Badge>{channelKindLabel(c.kind)}</Badge>
                {c.kind !== 'page' && c.kind !== 'manual' && <Badge tone={c.plant_as === 'second' ? 'accent' : 'neutral'}>{plantAsLabel(c.plant_as)}</Badge>}
                <span className="min-w-0 truncate font-mono text-xs text-muted">{channelSummary(c)}</span>
              </button>
              <Button
                size="sm"
                variant="ghost"
                icon={<Trash className="size-3.5" />}
                aria-label={`Remove ${isolate(channelLabel(c))}`}
                onClick={() => {
                  onChange(value.filter((_, j) => j !== i))
                  rows.remove(i)
                  setOpen(null)
                }}
              />
            </div>
            {problem && <div className="px-3 pb-2 text-[11.5px] text-err">{problem}.</div>}
            {noUpload && <div className="px-3 pb-2 text-[11.5px] text-warn">{noUpload}. Runs skip this channel until it can.</div>}
            {(expanded || opened.has(rows.keys[i])) && (
              <div hidden={!expanded}>
                <ChannelFields channel={c} surfaces={surfaces} onChange={(patch) => edit(i, patch)} />
              </div>
            )}
          </div>
        )
      })}
      <Menu
        align="start"
        trigger={
          <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />}>
            Add Channel
          </Button>
        }
      >
        {CHANNEL_KINDS.map((k) => (
          <MenuItem key={k.value} onSelect={() => add(blankChannel(k.value, ids))}>
            {k.label}
          </MenuItem>
        ))}
      </Menu>
      {shownDerived.length > 0 && (
        <div className="mt-2 border-t border-line pt-3">
          <div className="mb-1.5 text-xs font-medium text-muted">From the Primary Connector</div>
          <ul className="flex flex-col gap-1.5">
            {shownDerived.map((c) => (
              <li key={c.id} className="flex items-center justify-between gap-2 text-[13px]">
                <span className="flex min-w-0 items-center gap-2">
                  <span className="shrink-0">{channelLabel(c)}</span>
                  <Badge>{channelKindLabel(c.kind)}</Badge>
                  {c.kind !== 'page' && c.kind !== 'manual' && <Badge tone={c.plant_as === 'second' ? 'accent' : 'neutral'}>{plantAsLabel(c.plant_as)}</Badge>}
                  <span className="min-w-0 truncate font-mono text-xs text-muted">{channelSummary(c)}</span>
                </span>
                <Button size="sm" variant="ghost" icon={<Copy className="size-3.5" />} title="Edit a copy of it as a stored channel (it then replaces the derived one)" onClick={() => add(editableCopy(c))}>
                  Edit a Copy
                </Button>
              </li>
            ))}
          </ul>
          <p className="mt-1.5 text-xs text-muted">The connector knows these from its own configuration; runs use them like the others.</p>
        </div>
      )}
    </div>
  )
}
