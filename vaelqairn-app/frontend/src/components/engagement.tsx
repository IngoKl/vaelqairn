import type { Engagement } from '../api/types'
import { Field, Input, Textarea } from './ui'

export const NO_ENGAGEMENT: Engagement = { client: '', assessor: '', period_start: '', period_end: '', in_scope: '', out_of_scope: '', rules: '', classification: '' }

/** The optional facts a report for a client starts with; collapsed, as most projects need none. */
export function EngagementFields({ value, onChange, open }: { value: Engagement; onChange: (v: Engagement) => void; open?: boolean }) {
  const set = (k: keyof Engagement) => (e: { target: { value: string } }) => onChange({ ...value, [k]: e.target.value })
  const filled = (Object.values(value) as string[]).filter((v) => v.trim()).length
  return (
    <details className="rounded-md border border-line" open={open || undefined}>
      <summary className="cursor-pointer px-3 py-2 text-[13px] font-medium">
        Engagement Details
        <span className="ml-2 text-xs font-normal text-muted">{filled ? `${filled} filled` : 'optional, printed under the report title'}</span>
      </summary>
      <div className="grid gap-3 px-3 pb-3 sm:grid-cols-2">
        <Field label="Client">
          <Input maxLength={300} value={value.client} onChange={set('client')} />
        </Field>
        <Field label="Assessor">
          <Input maxLength={300} value={value.assessor} onChange={set('assessor')} />
        </Field>
        <Field label="Period Start">
          <Input type="date" value={value.period_start} onChange={set('period_start')} />
        </Field>
        <Field label="Period End" error={value.period_start && value.period_end && value.period_end < value.period_start ? 'The period cannot end before it starts' : undefined}>
          <Input type="date" min={value.period_start || undefined} value={value.period_end} onChange={set('period_end')} />
        </Field>
        <Field label="In Scope" help="In words, for the report. The hosts tests must keep to are set under Scope." className="sm:col-span-2">
          <Textarea rows={2} maxLength={10000} value={value.in_scope} onChange={set('in_scope')} />
        </Field>
        <Field label="Out of Scope" className="sm:col-span-2">
          <Textarea rows={2} maxLength={10000} value={value.out_of_scope} onChange={set('out_of_scope')} />
        </Field>
        <Field label="Rules and Limitations" className="sm:col-span-2">
          <Textarea rows={2} maxLength={10000} value={value.rules} onChange={set('rules')} />
        </Field>
        <Field label="Report Classification" help="For example Confidential; printed on every page." className="sm:col-span-2">
          <Input maxLength={100} value={value.classification} onChange={set('classification')} />
        </Field>
      </div>
    </details>
  )
}
