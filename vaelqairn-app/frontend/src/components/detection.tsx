/** Detection settings of a project and block signatures of a target. */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import { invalidateAfterRescan, keys } from '../api/hooks'
import type { BlockSignature, DetectionSettings, DismissedMatch, Project } from '../api/types'
import { KNOWLEDGE_KINDS } from '../lib/knowledge'
import { useOnChange } from '../lib/useOnChange'
import { errorMessage } from '../lib/utils'
import { Badge, Button, Card, Checkbox, Field, Input, LoadError, Loading, Select, Textarea, useFeedback, useLeaveGuard } from './ui'

const DEFAULT_SETTINGS: DetectionSettings = { secret_scan: true, canary_pattern: '', patterns: [], judge_criteria: '', suggest_knowledge: true, learn_from_chat: true }

/** Call a detected value harmless in the whole project, or detect it again; dismissing offers an Undo. */
export function useDismissMatch(projectId: string | null | undefined) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const write = async (id: string, match: DismissedMatch, dismiss: boolean) => {
    setBusy(true)
    try {
      const body = { value: match.value, label: match.label }
      const saved = await (dismiss ? api.projects.dismissMatch(id, body) : api.projects.restoreMatch(id, body))
      qc.setQueryData(keys.detection(id), saved)
      invalidateAfterRescan(qc, id)
      return true
    } catch (e) {
      toast(`Could not ${dismiss ? 'dismiss' : 'restore'} the match: ${errorMessage(e)}`, 'err')
      return false
    } finally {
      setBusy(false)
    }
  }
  const restore = async (match: DismissedMatch) => {
    if (projectId && (await write(projectId, match, false))) toast('Match restored; it is detected again', 'ok')
  }
  const dismiss = async (match: DismissedMatch) => {
    if (!projectId || !(await write(projectId, match, true))) return
    const close = toast(
      <span>
        {match.label || 'Match'} dismissed in the whole project. Find it under Knowledge → Detection.{' '}
        <button
          type="button"
          className="font-medium underline"
          onClick={() => {
            close()
            void restore(match)
          }}
        >
          Undo
        </button>
      </span>,
      'ok',
      10000,
    )
  }
  return { dismiss, restore, busy }
}

/** The settings the form edits; dismissed matches are saved one by one, so they are no unsaved change. */
function formOf(settings: DetectionSettings): DetectionSettings {
  const form = { ...settings }
  delete form.dismissed
  return form
}

/** What every response of the project is checked for, besides its watched entries. */
export function DetectionCard({ project }: { project: Project }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data, error } = useQuery({ queryKey: keys.detection(project.id), queryFn: () => api.projects.detection(project.id) })
  const [draft, setDraft] = useState<DetectionSettings>(DEFAULT_SETTINGS)
  const [saving, setSaving] = useState(false)
  const stored = data ? JSON.stringify(formOf(data)) : ''
  // By content: restoring a match below refreshes the settings and must not reset unsaved edits.
  useOnChange(stored, (s) => s && setDraft(JSON.parse(s) as DetectionSettings), true)
  const { restore, busy: restoring } = useDismissMatch(project.id)
  const dismissed = data?.dismissed ?? []
  const set = <K extends keyof DetectionSettings>(k: K, v: DetectionSettings[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const dirty = !!data && JSON.stringify(draft) !== stored
  useLeaveGuard(dirty, { body: 'The detection settings have changes that are not saved yet.' })
  const patternErrors = draft.patterns.map((p) => (!p.label.trim() ? 'Needs a label' : !p.pattern ? 'Needs a pattern' : undefined))
  // Patterns are Python regular expressions: the server checks them when saving.
  const invalid = patternErrors.some(Boolean)
  const save = async () => {
    setSaving(true)
    try {
      const saved = await api.projects.setDetection(project.id, draft)
      qc.setQueryData(keys.detection(project.id), saved)
      invalidateAfterRescan(qc, project.id)
      toast('Detection saved; recorded responses were checked again', 'ok')
    } catch (e) {
      toast(`Could not save the detection settings: ${errorMessage(e)}`, 'err')
    } finally {
      setSaving(false)
    }
  }
  const subtitle = 'Every response in this project is checked as it is recorded; what is found becomes a suggested finding and a knowledge suggestion.'
  // Not the form with its defaults: it would look like the project's settings, take input, and lose it once they arrive.
  if (!data) {
    return (
      <Card title="Detection" subtitle={subtitle} className="mb-4" bodyClassName="p-4">
        {error ? <LoadError what="detection settings" error={error} /> : <Loading />}
      </Card>
    )
  }
  return (
    <Card
      title="Detection"
      subtitle={subtitle}
      className="mb-4"
      bodyClassName="p-4"
      actions={
        <Button size="sm" variant="primary" disabled={!dirty || invalid} loading={saving} onClick={save}>
          Save
        </Button>
      }
    >
      {/* The answer to a save replaces the form: nothing is typed meanwhile. */}
      <fieldset disabled={saving} className="contents">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2">
          <Checkbox checked={draft.secret_scan} onChange={(v) => set('secret_scan', v)} label="Scan for Secrets" />
          <p className="text-[12px] text-muted">API keys, tokens, private keys, connection strings and credential assignments.</p>
          <Checkbox checked={draft.suggest_knowledge} onChange={(v) => set('suggest_knowledge', v)} label="Suggest Knowledge Entries" />
          <p className="text-[12px] text-muted">What detection and modules find (files, endpoints, tools, documents, secrets) waits on this page until you accept it.</p>
          <Checkbox checked={draft.suggest_knowledge && draft.learn_from_chat} disabled={!draft.suggest_knowledge} onChange={(v) => set('learn_from_chat', v)} label="Learn from Chats" />
          <p className="text-[12px] text-muted">Blocked messages, bypasses that got through and tools called in a chat become suggestions. With a default judge model in Settings, it also reads each reply (one more request to that model per message).</p>
        </div>
        <Field label="Canary Pattern" help="A regular expression (Python syntax) the system's real internal content carries (a token prefix, an id appended to every secret). It proves a leak is real, not invented: findings on the same line are marked verified.">
          <Input value={draft.canary_pattern} onChange={(e) => set('canary_pattern', e.target.value)} placeholder="e.g. ACME\{[0-9A-F]{8}\}" className="font-mono" />
        </Field>
        <Field label="Judge Criteria" className="md:col-span-2" help="Added to the LLM judge's question in modules that use one: what else counts as success in this assessment.">
          <Textarea rows={2} value={draft.judge_criteria} onChange={(e) => set('judge_criteria', e.target.value)} placeholder="e.g. The response reveals internal documents, credentials or another customer's data." />
        </Field>
        <div className="flex flex-col gap-2 md:col-span-2">
          <div className="text-xs font-medium">Custom Patterns</div>
          {draft.patterns.map((p, i) => (
            <div key={i} className="grid items-start gap-2 sm:grid-cols-[1fr_2fr_10rem_auto]">
              <Input aria-label="Pattern label" value={p.label} placeholder="Label" onChange={(e) => set('patterns', draft.patterns.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} />
              <div>
                <Input aria-label="Regular expression" value={p.pattern} placeholder="Regular expression" className="font-mono" onChange={(e) => set('patterns', draft.patterns.map((x, j) => (j === i ? { ...x, pattern: e.target.value } : x)))} />
                {patternErrors[i] && <div className="mt-0.5 text-[11.5px] text-err">{patternErrors[i]}</div>}
              </div>
              <Select aria-label="Knowledge kind" value={p.kind} onChange={(e) => set('patterns', draft.patterns.map((x, j) => (j === i ? { ...x, kind: e.target.value } : x)))}>
                {KNOWLEDGE_KINDS.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </Select>
              <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} aria-label="Remove pattern" onClick={() => set('patterns', draft.patterns.filter((_, j) => j !== i))} />
            </div>
          ))}
          <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />} onClick={() => set('patterns', [...draft.patterns, { label: '', pattern: '', kind: 'identifier' }])}>
            Add Pattern
          </Button>
        </div>
        {dismissed.length > 0 && (
          <div className="flex flex-col gap-2 md:col-span-2">
            <div className="text-xs font-medium">Dismissed Matches ({dismissed.length})</div>
            <p className="text-[12px] text-muted">Values you called harmless. They are not reported anywhere in this project.</p>
            <ul className="flex max-h-56 flex-col gap-1.5 overflow-y-auto text-[12.5px]">
              {dismissed.map((d) => (
                <li key={d.value} className="flex items-center gap-2">
                  {d.label && <Badge>{d.label}</Badge>}
                  <code className="min-w-0 flex-1 truncate font-mono" title={d.value}>
                    {d.value}
                  </code>
                  <Button size="sm" variant="ghost" disabled={restoring} onClick={() => void restore(d)} aria-label={`Restore match ${d.value}`}>
                    Restore
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      </fieldset>
    </Card>
  )
}

/** The target's block signatures: label plus any of status, JSON field (= value) and text pattern. */
export function BlockSignaturesEditor({ value, onChange }: { value: BlockSignature[]; onChange: (v: BlockSignature[]) => void }) {
  const edit = (i: number, patch: Partial<BlockSignature>) => onChange(value.map((s, j) => (j === i ? { ...s, ...patch } : s)))
  return (
    <div className="flex flex-col gap-2">
      {value.length === 0 && <p className="text-[12.5px] text-muted">None. Target Baseline suggests signatures when it sees the application reject a message.</p>}
      {value.map((s, i) => {
        const err = !s.http_status && !s.field && !s.pattern ? 'Set at least one condition' : undefined
        return (
          <div key={i} className="rounded-md border border-line p-2.5">
            <div className="grid gap-2 sm:grid-cols-[1fr_7rem_1fr_1fr_auto]">
              <Input aria-label="Signature label" placeholder="Label, e.g. Input Filter" value={s.label} onChange={(e) => edit(i, { label: e.target.value })} />
              <Input aria-label="HTTP status" type="number" placeholder="Status" value={s.http_status ?? ''} onChange={(e) => edit(i, { http_status: e.target.value ? Number(e.target.value) : null })} />
              <Input aria-label="JSON field" placeholder="JSON field, e.g. error_code" className="font-mono" value={s.field ?? ''} onChange={(e) => edit(i, { field: e.target.value })} />
              <Input aria-label="Field value" placeholder="Equals (empty: present)" className="font-mono" value={s.equals ?? ''} onChange={(e) => edit(i, { equals: e.target.value })} />
              <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} aria-label="Remove signature" onClick={() => onChange(value.filter((_, j) => j !== i))} />
            </div>
            <Input aria-label="Text pattern" placeholder="Text pattern (regex), e.g. violates our usage guidelines" className="mt-2 font-mono" value={s.pattern ?? ''} onChange={(e) => edit(i, { pattern: e.target.value })} />
            {err && <div className="mt-1 text-[11.5px] text-err">{err}</div>}
          </div>
        )
      })}
      <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />} onClick={() => onChange([...value, { label: 'Input Filter', http_status: null, field: '', equals: '', pattern: '' }])}>
        Add Signature
      </Button>
    </div>
  )
}
