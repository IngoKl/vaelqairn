import { useState } from 'react'
import { Link } from 'react-router'
import { usePromptSets } from '../../api/hooks'
import type { PromptSet } from '../../api/types'
import { choosableSets, MAX_SETS } from '../../lib/autopilotSets'
import { plural } from '../../lib/utils'
import { Checkbox, Input, LoadError } from '../ui'

/** Above this many sets, a filter helps to find one. */
const FILTER_FROM = 8

/** The prompt sets a session should use, beside those it writes itself. */
export function PromptSetsField({ value, onChange }: { value: string[]; onChange: (ids: string[]) => void }) {
  const { data: sets, error } = usePromptSets()
  const [filter, setFilter] = useState('')
  const groups = choosableSets(sets ?? [])
  const total = groups.own.length + groups.written.length + groups.installed.length
  const wanted = filter.trim().toLowerCase()
  const shown = (list: PromptSet[]) => list.filter((s) => !wanted || value.includes(s.id) || `${s.name} ${s.description}`.toLowerCase().includes(wanted))
  const group = (title: string, list: PromptSet[]) =>
    list.length > 0 && (
      <div>
        <p className="mb-1 text-[11px] font-medium text-faint">{title}</p>
        <div className="flex flex-col gap-1.5">
          {list.map((s) => (
            <Checkbox
              key={s.id}
              checked={value.includes(s.id)}
              disabled={!value.includes(s.id) && value.length >= MAX_SETS}
              onChange={(on) => onChange(on ? [...value, s.id] : value.filter((id) => id !== s.id))}
              label={
                <span className="min-w-0 break-words">
                  {s.name}{' '}
                  <span className="text-xs text-muted">
                    {plural(s.prompt_count, 'prompt')}
                  </span>
                </span>
              }
            />
          ))}
        </div>
      </div>
    )
  const own = shown(groups.own)
  const written = shown(groups.written)
  const installed = shown(groups.installed)
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-1.5 text-xs font-medium">{value.length ? `Your Prompt Sets (${value.length} Chosen)` : 'Your Prompt Sets (Optional)'}</legend>
      <LoadError what="prompt sets" error={error} />
      {sets && total === 0 ? (
        <p className="rounded-md bg-surface-2 p-2.5 text-xs text-muted">
          No prompt sets yet.{' '}
          <Link to="/prompt-sets" target="_blank" className="text-accent hover:underline">
            Create One
          </Link>{' '}
          if you have prompts of your own for this application.
        </p>
      ) : (
        <div className="flex max-h-56 flex-col gap-3 overflow-y-auto rounded-md border border-line p-3">
          {total > FILTER_FROM && <Input type="search" className="shrink-0" aria-label="Filter prompt sets" placeholder="Filter Prompt Sets…" value={filter} onChange={(e) => setFilter(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()} />}
          {group('Your Sets', own)}
          {group('Written by Autopilot', written)}
          {group('Installed Packs', installed)}
          {sets && own.length + written.length + installed.length === 0 && <p className="text-xs text-muted">No prompt set matches.</p>}
        </div>
      )}
      <p className="text-[11.5px] text-muted">Prompts you designed for this application. The session tests with them first, in addition to the built-in prompts and those it writes itself.</p>
    </fieldset>
  )
}
