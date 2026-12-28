import { Plus, X } from 'lucide-react'
import type { ProjectScope } from '../api/types'
import { fromRows, pastedRows, REACHES, scopeSummary, tidyRow, type Reach, type ScopeList as List, type ScopeRow, type ScopeRows } from '../lib/scope'
import { useEffect, useRef, useState } from 'react'
import { Button, Input, Select } from './ui'

const NEW_ROW: ScopeRow = { host: '', reach: 'host' }

function Rows({ rows, onChange, what, list }: { rows: ScopeRow[]; onChange: (rows: ScopeRow[]) => void; what: string; list: List }) {
  return (
    <ul className="flex flex-col gap-1.5">
      {rows.map((r, i) => (
        <li key={i} className="flex flex-wrap items-center gap-1.5 sm:flex-nowrap">
          <Input
            className="min-w-0 flex-1"
            value={r.host}
            maxLength={2000}
            spellCheck={false}
            autoCapitalize="none"
            aria-label={`${what}: Host ${i + 1}`}
            placeholder={list === 'excluded' ? 'example.com or example.com/admin' : 'example.com'}
            onChange={(e) => onChange(rows.with(i, { ...r, host: e.target.value }))}
            onBlur={() => r.host.trim() && onChange(rows.with(i, tidyRow(r, list)))}
            onPaste={(e) => {
              const pasted = pastedRows(e.clipboardData.getData('text'), r.reach, list)
              if (!pasted || r.host.trim()) return
              e.preventDefault()
              onChange(rows.toSpliced(i, 1, ...pasted))
            }}
          />
          <Select className="w-44 shrink-0" value={r.reach} aria-label={`${what}: What ${r.host || `Host ${i + 1}`} Covers`} onChange={(e) => onChange(rows.with(i, { ...r, reach: e.target.value as Reach }))}>
            {REACHES.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
          <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} aria-label={`Remove ${r.host || `Host ${i + 1}`}`} onClick={() => onChange(rows.toSpliced(i, 1))} />
        </li>
      ))}
    </ul>
  )
}

/** The hosts in scope, and exceptions from them. ``none``: what holds without any host. */
export function ScopeFields({ value, onChange, none }: { value: ScopeRows; onChange: (v: ScopeRows) => void; none: string }) {
  return (
    <div className="flex flex-col gap-3">
      <fieldset className="flex flex-col gap-1.5">
        <legend className="mb-1.5 text-xs font-medium">In Scope</legend>
        {value.hosts.length === 0 ? <p className="text-xs text-muted">{none}</p> : <Rows list="hosts" what="In Scope" rows={value.hosts} onChange={(hosts) => onChange({ ...value, hosts })} />}
        <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />} onClick={() => onChange({ ...value, hosts: [...value.hosts, NEW_ROW] })}>
          Add Host
        </Button>
      </fieldset>
      <fieldset className="flex flex-col gap-1.5">
        <legend className="mb-1.5 text-xs font-medium">Out of Scope</legend>
        {value.excluded.length === 0 ? (
          <p className="text-xs text-muted">Exceptions, such as a payment host below a domain that is in scope, or an address with everything below it: <code>localhost:3000/admin</code>.</p>
        ) : (
          <Rows list="excluded" what="Out of Scope" rows={value.excluded} onChange={(excluded) => onChange({ ...value, excluded })} />
        )}
        <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />} onClick={() => onChange({ ...value, excluded: [...value.excluded, NEW_ROW] })}>
          Add Exception
        </Button>
      </fieldset>
      <p className="text-[11.5px] text-muted">
        A host stands for ports 80 and 443; add another port to it, like <code>localhost:3000</code>. Paste a list to add several hosts at once.
      </p>
    </div>
  )
}

/** The scope of a project in its dialogs; collapsed until there is one, or it is asked for. */
export function ScopeSection({ value, onChange, open }: { value: ScopeRows; onChange: (v: ScopeRows) => void; open?: boolean }) {
  const [hosts, excluded] = [fromRows(value.hosts).length, fromRows(value.excluded, 'excluded').length]
  // Only at first: it must not close while the last host is being replaced.
  const [opened] = useState(open || hosts + excluded > 0)
  const box = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    if (open) box.current?.scrollIntoView({ block: 'center' })
  }, [open])
  return (
    <details ref={box} className="rounded-md border border-line" open={opened || undefined}>
      <summary className="cursor-pointer px-3 py-2 text-[13px] font-medium">
        Scope
        <span className="ml-2 text-xs font-normal text-muted">{scopeSummary(hosts, excluded)}</span>
      </summary>
      <div className="px-3 pb-3">
        <p className="mb-3 text-xs text-muted">Runs, chats and Autopilot sessions of this project {!hosts && excluded ? 'never reach the exceptions' : 'reach only these hosts'}, also when a system redirects elsewhere. Judges, attackers and planners are not affected.</p>
        <ScopeFields value={value} onChange={onChange} none={excluded ? 'No host listed: every target outside the exceptions may be tested.' : 'No host yet: every target may be tested.'} />
      </div>
    </details>
  )
}

/** A scope to read: one line per entry. */
export function ScopeList({ scope }: { scope: ProjectScope }) {
  const part = (title: string, entries: string[]) =>
    entries.length > 0 && (
      <div>
        <p className="text-xs text-muted">{title}</p>
        <ul className="mt-0.5 flex flex-col gap-0.5">
          {entries.map((h) => (
            <li key={h} className="font-mono text-xs break-all">
              {h}
            </li>
          ))}
        </ul>
      </div>
    )
  return (
    <div className="flex flex-col gap-2.5">
      {part('In Scope', scope.hosts)}
      {part('Out of Scope', scope.excluded)}
    </div>
  )
}
