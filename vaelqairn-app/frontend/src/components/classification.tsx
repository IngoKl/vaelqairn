/** A finding's classification fields: a chip picker (ATLAS, OWASP Agentic) and the CVSS vector. */
import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { useDeferredValue } from 'react'
import { api } from '../api/client'
import { keys, useClassification } from '../api/hooks'
import type { Severity } from '../api/types'
import { farApart, severityLabel } from '../lib/severity'
import { errorMessage } from '../lib/utils'
import { Field, Input, Select } from './ui'

export interface ChipOption {
  id: string
  label: string
  group?: string
}

/** Several values of a long list: removable chips, and a select (grouped where given) to add one. */
export function ChipPicker({ value, onChange, options, noun, listLabel }: { value: string[]; onChange: (v: string[]) => void; options: ChipOption[]; noun: string; listLabel: string }) {
  const groups = new Map<string, ChipOption[]>()
  for (const o of options.filter((o) => !value.includes(o.id))) groups.set(o.group ?? '', [...(groups.get(o.group ?? '') ?? []), o])
  const labelOf = (id: string) => options.find((o) => o.id === id)?.label ?? id
  const items = (list: ChipOption[]) =>
    list.map((o) => (
      <option key={o.id} value={o.id}>
        {o.label}
      </option>
    ))
  return (
    <div className="flex flex-col gap-1.5">
      {value.length > 0 && (
        <ul className="flex flex-col gap-1" aria-label={listLabel}>
          {value.map((id) => (
            <li key={id} className="flex items-start gap-2 rounded-md border border-info/25 bg-info-soft px-2 py-1 text-xs break-words text-info">
              <span className="min-w-0 flex-1">{labelOf(id)}</span>
              <button type="button" aria-label={`Remove ${labelOf(id)}`} title="Remove" className="-my-0.5 shrink-0 rounded p-1 hover:bg-info/15 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent" onClick={() => onChange(value.filter((x) => x !== id))}>
                <X className="size-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <Select aria-label={`Add ${noun}`} value="" onChange={(e) => e.target.value && onChange([...value, e.target.value])}>
        <option value="">{value.length ? `Add ${noun}…` : `None — Add ${noun}…`}</option>
        {[...groups.entries()].map(([group, list]) =>
          group ? (
            <optgroup key={group} label={group}>
              {items(list)}
            </optgroup>
          ) : (
            items(list)
          ),
        )}
      </Select>
    </div>
  )
}

/** The CVSS vector with its score: computed for 3.1, typed for 4.0. It never changes the severity. */
export function CvssFields({ vector, score, severity, onChange }: { vector: string; score: number | null | undefined; severity: Severity; onChange: (vector: string, score: number | null) => void }) {
  const { data: classification } = useClassification()
  const deferred = useDeferredValue(vector.trim())
  const { data, error } = useQuery({ queryKey: keys.cvss(deferred), queryFn: () => api.findings.rateCvss(deferred), enabled: !!deferred, retry: false })
  const four = vector.trim().startsWith('CVSS:4.0')
  const current = deferred && !error ? data : undefined
  const shown = four ? score : current?.score
  const rating = four ? (score == null ? null : ratingOf(score)) : current?.rating
  return (
    <>
      <Field
        label="CVSS Vector"
        className={four ? undefined : 'sm:col-span-2'}
        error={deferred && error ? errorMessage(error) : undefined}
        help={
          <>
            {shown != null && rating ? `Score ${shown.toFixed(1)}, ${rating === 'info' ? 'None' : severityLabel(rating)}. ` : 'Optional. '}
            {rating && farApart(severity, rating) && <span className="text-warn">That is far from the severity {severityLabel(severity)}: check which one is meant. </span>}
            FIRST calculator:{' '}
            {Object.entries(classification?.calculators ?? {}).map(([version, url], i) => (
              <span key={version}>
                {i > 0 && ', '}
                <a href={url} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                  {version}
                </a>
              </span>
            ))}
            .
          </>
        }
      >
        <Input value={vector} placeholder="CVSS:3.1/AV:N/AC:L/…" spellCheck={false} className="font-mono text-xs" onChange={(e) => onChange(e.target.value, score ?? null)} />
      </Field>
      {four && (
        <Field label="CVSS 4.0 Score" help="Type the score the calculator shows.">
          <Input type="number" min={0} max={10} step={0.1} value={score ?? ''} onChange={(e) => onChange(vector, e.target.value === '' ? null : Number(e.target.value))} />
        </Field>
      )}
    </>
  )
}

/** The specification's qualitative rating, in severity words. */
function ratingOf(score: number): Severity {
  return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info'
}
