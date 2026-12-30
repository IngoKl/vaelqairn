import { ChevronDown, ChevronRight } from 'lucide-react'
import { useId, type Dispatch, type SetStateAction } from 'react'
import type { ModuleInfo, RunOptions, Target } from '../../api/types'
import { asRateUnit, fmtRate, RATE_UNITS } from '../../lib/rateUnits'
import { TagEditor } from '../misc'
import { ControlField, NumberInput } from '../SchemaForm'
import { Card, Checkbox, Field, Input, Select, Textarea } from '../ui'

/** Default of the run option ``stop_after_failures`` (``DEFAULT_STOP_AFTER_FAILURES`` on the server). */
const DEFAULT_STOP_AFTER_FAILURES = 25

/** An emptied field leaves the option to its default. */
const numberOrNull = (text: string) => (text === '' ? null : Number(text))

/** Step 2: how fast the run may go, what stops it, and its name, tags and notes. Folded until opened. */
export function RunOptionsCard({
  mod,
  target,
  open,
  onOpenChange,
  options,
  setOptions,
  name,
  onName,
  tags,
  onTags,
  notes,
  onNotes,
}: {
  mod: ModuleInfo | undefined
  target: Target | undefined
  open: boolean
  onOpenChange: (open: boolean) => void
  options: RunOptions
  setOptions: Dispatch<SetStateAction<RunOptions>>
  name: string
  onName: (name: string) => void
  tags: string[]
  onTags: (tags: string[]) => void
  notes: string
  onNotes: (notes: string) => void
}) {
  const formId = useId()
  return (
    <Card
      title={
        <button type="button" aria-expanded={open} className="flex items-center gap-1 rounded focus-visible:outline-2 focus-visible:outline-accent" onClick={() => onOpenChange(!open)}>
          {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />} Pacing, Safety & Labels
        </button>
      }
      bodyClassName={open ? 'p-4' : 'hidden'}
    >
      <div className="grid gap-4 sm:grid-cols-3">
        <Field label="Concurrency" help={`Target default: ${target?.defaults.max_concurrency ?? '—'}`}>
          <Input
            type="number"
            min={1}
            placeholder={String(target?.defaults.max_concurrency ?? '')}
            value={options.concurrency ?? ''}
            onChange={(e) =>
              setOptions({
                ...options,
                concurrency: numberOrNull(e.target.value),
              })
            }
          />
        </Field>
        <Field label="Rate Limit" help={`Target: ${fmtRate(target?.defaults.rate_limit, target?.defaults.rate_unit)} · 0 disables`}>
          <Input
            type="number"
            min={0}
            step="any"
            placeholder={target?.defaults.rate_limit ? String(target.defaults.rate_limit) : 'unlimited'}
            value={options.rate_limit ?? ''}
            onChange={(e) =>
              setOptions({
                ...options,
                rate_limit: numberOrNull(e.target.value),
                // The unit belongs to the rate: clearing the rate drops its unit too.
                ...(e.target.value === '' ? { rate_unit: null } : {}),
              })
            }
          />
        </Field>
        <Field label="Per" help={options.rate_limit == null ? 'Enter a rate limit first: the unit applies to it' : undefined}>
          <Select
            disabled={options.rate_limit == null}
            value={options.rate_limit == null ? '' : (options.rate_unit ?? '')}
            onChange={(e) =>
              setOptions({
                ...options,
                rate_unit: asRateUnit(e.target.value, null),
              })
            }
          >
            <option value="">Target Default ({RATE_UNITS.find((u) => u.value === target?.defaults.rate_unit)?.label ?? '—'})</option>
            {RATE_UNITS.map((u) => (
              <option key={u.value} value={u.value}>
                {u.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Retries" help={`On 429 / 5xx · module default ${mod?.default_max_retries ?? '—'}`}>
          <Input
            type="number"
            min={0}
            max={20}
            placeholder={String(mod?.default_max_retries ?? '')}
            value={options.max_retries ?? ''}
            onChange={(e) =>
              setOptions({
                ...options,
                max_retries: numberOrNull(e.target.value),
              })
            }
          />
        </Field>
        <Field label="Timeout (s)">
          <Input
            type="number"
            min={1}
            placeholder={target?.defaults.timeout_s ? String(target.defaults.timeout_s) : 'connector default'}
            value={options.timeout_s ?? ''}
            onChange={(e) =>
              setOptions({
                ...options,
                timeout_s: numberOrNull(e.target.value),
              })
            }
          />
        </Field>
        <ControlField id={`${formId}-cap`} name="max_total_requests" label="Safety Cap (Requests)">
          {/* Clearing the field shows the default instead of snapping to 1 (typing "500" would give "1500"). */}
          <NumberInput
            ariaLabel="Safety cap (requests)"
            integer
            min={1}
            max={1_000_000}
            fallback={2000}
            value={options.max_total_requests ?? 2000}
            onChange={(v) => setOptions((o) => ({ ...o, max_total_requests: typeof v === 'number' ? Math.max(1, v) : 2000 }))}
          />
        </ControlField>
        <Field label="Safety Cap (Tokens)" help="Sent and received, judge and attacker included. Checked before each request, so requests in flight can overshoot it. Empty: no cap.">
          <Input
            type="number"
            min={1}
            step={1}
            placeholder="no cap"
            value={options.max_total_tokens ?? ''}
            onChange={(e) =>
              setOptions({
                ...options,
                max_total_tokens: numberOrNull(e.target.value),
              })
            }
          />
        </Field>
        <ControlField id={`${formId}-breaker`} name="stop_after_failures" label="Stop After Identical Failures" help="Stops the run when this many requests in a row fail the same way (target down, wrong key). 0 never stops.">
          <NumberInput
            ariaLabel="Stop after identical failures"
            integer
            min={0}
            max={1_000_000}
            fallback={DEFAULT_STOP_AFTER_FAILURES}
            value={options.stop_after_failures ?? DEFAULT_STOP_AFTER_FAILURES}
            onChange={(v) => setOptions((o) => ({ ...o, stop_after_failures: typeof v === 'number' ? Math.max(0, v) : DEFAULT_STOP_AFTER_FAILURES }))}
          />
        </ControlField>
        <Field help="The system may already have acted on the first attempt, so an agent could perform an action twice." className="justify-center">
          <Checkbox checked={!!options.retry_on_timeout} onChange={(v) => setOptions((o) => ({ ...o, retry_on_timeout: v }))} label="Retry Timeouts" />
        </Field>
      </div>
      <div className="mt-4 grid gap-4 sm:grid-cols-2">
        <Field label="Run Name" help="Defaults to module · target · prompt set">
          <Input value={name} onChange={(e) => onName(e.target.value)} />
        </Field>
        <Field label="Tags">
          <TagEditor tags={tags} onChange={onTags} />
        </Field>
        <Field label="Run Notes" className="sm:col-span-2" help="Printed under the run in the report. For notes you can search and link to results, use the project's Notes.">
          <Textarea rows={2} value={notes} onChange={(e) => onNotes(e.target.value)} placeholder="Hypothesis, system version, anything you want to remember" />
        </Field>
      </div>
    </Card>
  )
}
