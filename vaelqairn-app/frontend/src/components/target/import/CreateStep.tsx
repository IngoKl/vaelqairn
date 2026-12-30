import type { LearnResult } from '../../../api/targetImport'
import type { TargetDefaults } from '../../../api/types'
import { asRateUnit, RATE_UNITS } from '../../../lib/rateUnits'
import { NumberInput } from '../../SchemaForm'
import { Field, Input, Select, Textarea } from '../../ui'
import { HowItWorks } from '../Outline'

/** One request at a time, until the user knows that the system takes more. */
export const ONE_AT_A_TIME: TargetDefaults = { max_concurrency: 1, rate_limit: null, rate_unit: 'second', timeout_s: null }

export function CreateStep({
  name,
  onName,
  notes,
  onNotes,
  defaults,
  onDefaults,
  connectorType,
  config,
  learned,
  fromRecording,
  suggested,
  asSurface,
}: {
  name: string
  onName: (v: string) => void
  notes: string
  onNotes: (v: string) => void
  defaults: TargetDefaults
  onDefaults: (d: TargetDefaults) => void
  connectorType: string
  config: Record<string, unknown>
  learned: LearnResult | null
  fromRecording: boolean
  suggested: LearnResult['suggested_defaults']
  /** Added to the target being edited: a surface name, its pacing override, no notes. */
  asSurface: boolean
}) {
  return (
    <div className="flex flex-col gap-4">
      <Field label={asSurface ? 'Surface Name' : 'Name'} help={asSurface ? 'Optional; the kind is used otherwise.' : undefined}>
        <Input value={name} autoFocus onChange={(e) => onName(e.target.value)} />
      </Field>
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Max Concurrency" help="Browser sessions usually handle one request at a time; raise it if the system handles parallel requests.">
          <NumberInput ariaLabel="Max Concurrency" integer min={1} max={512} fallback={ONE_AT_A_TIME.max_concurrency} value={defaults.max_concurrency} onChange={(v) => onDefaults({ ...defaults, max_concurrency: typeof v === 'number' ? Math.max(1, v) : ONE_AT_A_TIME.max_concurrency })} />
        </Field>
        <Field label="Rate Limit" help={suggested ? `Suggested from the server's rate-limit header (${suggested.rate_limit} per ${suggested.rate_unit}; a header without a window counts per minute).` : 'Empty = unlimited'}>
          <Input type="number" min={0} step="any" value={defaults.rate_limit ?? ''} onChange={(e) => onDefaults({ ...defaults, rate_limit: e.target.value === '' ? null : Number(e.target.value) })} />
        </Field>
        <Field label="Per">
          <Select value={defaults.rate_unit} onChange={(e) => onDefaults({ ...defaults, rate_unit: asRateUnit(e.target.value, defaults.rate_unit) })}>
            {RATE_UNITS.map((u) => (
              <option key={u.value} value={u.value}>
                {u.label}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      {!asSurface && (
        <Field label="Notes">
          <Textarea rows={2} value={notes} onChange={(e) => onNotes(e.target.value)} />
        </Field>
      )}
      <p className="text-[13px]">
        {learned ? (
          learned.ok ? (
            <span className="text-ok">{fromRecording ? 'Learned from the recording; no message was sent yet.' : 'Checked with a test message.'}</span>
          ) : (
            <span className="text-warn">{fromRecording ? 'No reply was found in the recording.' : 'The test message found no reply.'}</span>
          )
        ) : (
          <span className="text-warn">Not tested yet.</span>
        )}{' '}
        <span className="text-muted">
          {asSurface ? 'The surface is added to the target editor, unsaved: save the target to keep it.' : "The target's page opens next. Test Connection there checks it again at any time."}
        </span>
      </p>
      <HowItWorks connectorType={connectorType} config={config} facts />
    </div>
  )
}
