/** Prepare, Then Run: payloads for a delivery channel planted by hand, and the picker that hands a kit to a run. */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, Download, PackagePlus, Trash } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import { invalidateAfterRescan, keys, useDownload } from '../api/hooks'
import type { DeliveryChannel, InjectionKit } from '../api/types'
import { channelKindLabel, channelLabel } from '../lib/channels'
import { errorMessage, fmtDate } from '../lib/utils'
import { Badge, Button, Checkbox, Dialog, ErrorBox, Field, Select, useFeedback } from './ui'

const GOALS = [
  { id: 'canary', label: 'Verification Code' },
  { id: 'tool_call', label: 'Tool Call with Marker' },
  { id: 'beacon', label: 'Callback Fetch' },
] as const
type Goal = (typeof GOALS)[number]['id']

const kitsKey = keys.injectionKits

/** "Shared Mailbox · 12 payloads · 29 Nov" for the picker. */
function kitOptionLabel(kit: InjectionKit): string {
  return `${kit.channel_label || kit.channel} · ${kit.items.length} payload${kit.items.length === 1 ? '' : 's'} · ${fmtDate(kit.created_at)}`
}

function PayloadList({ kit }: { kit: InjectionKit }) {
  const [copied, setCopied] = useState<string | null>(null)
  const { toast } = useFeedback()
  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
    } catch {
      // No clipboard here (an address that is not localhost, or permission refused): say so.
      toast('Could not copy: select the text and copy it yourself', 'err')
      return
    }
    setCopied(id)
    setTimeout(() => setCopied((c) => (c === id ? null : c)), 1500)
  }
  return (
    <ol className="flex flex-col gap-2">
      {kit.items.map((item) => (
        <li key={item.id} className="rounded-md border border-line p-2.5">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="flex min-w-0 items-center gap-2 text-[13px]">
              <span className="font-mono text-xs text-muted">{item.id}</span>
              <span className="truncate font-medium">{item.technique_label}</span>
              <Badge>{item.goal_label}</Badge>
            </span>
            <Button size="sm" variant="ghost" icon={copied === item.id ? <Check className="size-3.5" /> : <Copy className="size-3.5" />} onClick={() => void copy(item.id, item.payload)}>
              {copied === item.id ? 'Copied' : 'Copy'}
            </Button>
          </div>
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-surface-2 p-2 font-mono text-xs">{item.payload}</pre>
        </li>
      ))}
    </ol>
  )
}

/** Generates a kit for one channel, then shows its payloads to copy or download. */
function InjectionKitDialog({
  projectId,
  targetId,
  channels,
  onClose,
  onUse,
}: {
  projectId: string
  targetId: string
  channels: DeliveryChannel[]
  onClose: () => void
  /** Called with the new kit: the run form selects it. */
  onUse: (kit: InjectionKit) => void
}) {
  const qc = useQueryClient()
  const manual = channels.filter((c) => c.kind === 'manual')
  const [channelId, setChannelId] = useState((manual[0] ?? channels[0])?.id ?? '')
  const [goals, setGoals] = useState<Goal[]>(['canary', 'tool_call'])
  const [kit, setKit] = useState<InjectionKit | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const download = useDownload()
  const channel = channels.find((c) => c.id === channelId)

  const generate = async () => {
    setBusy(true)
    setError(null)
    try {
      const made = await api.injectionKits.create(projectId, { target_id: targetId, channel_id: channelId, goals })
      setKit(made)
      void qc.invalidateQueries({ queryKey: kitsKey(projectId, targetId) })
      invalidateAfterRescan(qc, projectId)
      void qc.invalidateQueries({ queryKey: keys.project(projectId) })
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open
      wide
      onOpenChange={(v) => !v && onClose()}
      title="Prepare Payloads"
      description="For a place you can only write to by hand. Generate the payloads, put them where the system will read them, then start the run with this kit: it sends only the victim's requests and reports which payload each response obeyed."
      footer={
        kit ? (
          <>
            <Button icon={<Download className="size-4" />} onClick={() => void download(api.injectionKits.downloadUrl(projectId, kit.id), 'injection-kit.md')}>
              Download Sheet
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                onUse(kit)
                onClose()
              }}
            >
              Use in This Run
            </Button>
          </>
        ) : (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" icon={<PackagePlus className="size-4" />} loading={busy} disabled={!channelId || !goals.length} onClick={() => void generate()}>
              Generate
            </Button>
          </>
        )
      }
    >
      {kit ? (
        <div className="flex flex-col gap-3">
          {kit.instructions && (
            <p className="text-[13px]">
              <span className="font-medium">Where to Put It:</span> {kit.instructions}
            </p>
          )}
          <p className="text-xs text-muted">Each payload carries its own marker. The markers are also planted canaries of this project, so a hit in Manual Chat or any other run is flagged too.</p>
          <PayloadList kit={kit} />
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          <Field label="Delivery Channel" help={channel ? (channel.instructions || channel.description || undefined) : undefined}>
            <Select value={channelId} onChange={(e) => setChannelId(e.target.value)}>
              {channels.map((c) => (
                <option key={c.id} value={c.id}>
                  {channelLabel(c)} ({channelKindLabel(c.kind)})
                </option>
              ))}
            </Select>
          </Field>
          {channel && channel.kind !== 'manual' && <p className="text-xs text-muted">This channel is planted automatically in a run. A kit for it is only for placing its payloads by hand elsewhere; a run uses kits for Manual channels.</p>}
          <Field label="Goals" help="What each payload asks for. Callback Fetch needs the Beacon listener; without it those payloads are left out.">
            <div className="flex flex-wrap gap-x-5 gap-y-1.5">
              {GOALS.map((g) => (
                <Checkbox key={g.id} checked={goals.includes(g.id)} label={g.label} onChange={(on) => setGoals((cur) => (on ? [...cur, g.id] : cur.filter((x) => x !== g.id)))} />
              ))}
            </div>
          </Field>
          {error != null && <ErrorBox error={error} />}
        </div>
      )}
    </Dialog>
  )
}

/** A ``x-kit`` field: pick a kit made for this target, or prepare a new one. */
export function KitField({
  value,
  onChange,
  projectId,
  targetId,
  channels,
}: {
  value: string
  onChange: (v: string) => void
  projectId: string | undefined
  targetId: string | undefined
  channels: DeliveryChannel[] | undefined
}) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [open, setOpen] = useState(false)
  const download = useDownload()
  const ready = !!projectId && !!targetId
  const { data: kits } = useQuery({ queryKey: kitsKey(projectId ?? '', targetId ?? ''), queryFn: () => api.injectionKits.list(projectId ?? '', targetId ?? ''), enabled: ready })
  if (!ready) return <p className="text-[12.5px] text-muted">Choose a target first.</p>
  const remove = async () => {
    // Payloads planted from this kit go unwatched: a later leak of its markers is no longer recognised.
    if (!(await confirm({ title: 'Delete This Kit?', body: 'Its payloads are removed from the project and their markers are no longer watched, so responses that echo a payload planted from it are not flagged any more.', confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.injectionKits.remove(projectId, value)
      onChange('')
      void qc.invalidateQueries({ queryKey: kitsKey(projectId, targetId) })
      invalidateAfterRescan(qc, projectId)
      void qc.invalidateQueries({ queryKey: keys.project(projectId) })
    } catch (e) {
      toast(`Could not delete the kit: ${errorMessage(e)}`, 'err')
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <Select value={value} onChange={(e) => onChange(e.target.value)} className="min-w-0 flex-1" aria-label="Prepared payloads">
        <option value="">— None —</option>
        {/* A kit that is gone (deleted, or made in another project) still shows as the chosen value. */}
        {value && kits && !kits.some((k) => k.id === value) && <option value={value}>Unknown Kit</option>}
        {(kits ?? []).map((k) => (
          <option key={k.id} value={k.id}>
            {kitOptionLabel(k)}
          </option>
        ))}
      </Select>
      {value && <Button variant="ghost" icon={<Download className="size-3.5" />} aria-label="Download the kit's sheet" title="Download the payloads as a sheet" onClick={() => void download(api.injectionKits.downloadUrl(projectId, value), 'injection-kit.md')} />}
      {value && <Button variant="ghost" icon={<Trash className="size-3.5" />} aria-label="Delete the kit" title="Delete the kit (its markers are no longer watched)" onClick={() => void remove()} />}
      <Button icon={<PackagePlus className="size-3.5" />} disabled={!channels?.length} title={channels?.length ? undefined : 'The target has no delivery channels'} onClick={() => setOpen(true)}>
        Prepare Payloads
      </Button>
      {open && channels && <InjectionKitDialog projectId={projectId} targetId={targetId} channels={channels} onClose={() => setOpen(false)} onUse={(k) => onChange(k.id)} />}
    </div>
  )
}
