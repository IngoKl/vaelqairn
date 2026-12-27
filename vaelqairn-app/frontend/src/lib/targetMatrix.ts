/** Pure helpers for the target comparison table (one assessment on several targets). */

import type { Run, TargetMatrix, TargetMatrixCell, TargetMatrixRow } from '../api/types'
import { fmtPp } from './rateCompare'
import { severityLabel } from './severity'
import { fmtCi, fmtInt, fmtPct, plural } from './utils'

const STATE_LABELS: Record<TargetMatrixCell['state'], string> = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  cancelled: 'Cancelled',
  interrupted: 'Interrupted',
  stopped: 'Stopped Early',
  not_applicable: 'Not Applicable',
  missing: 'Run Removed',
}

export const stateLabel = (s: TargetMatrixCell['state']) => STATE_LABELS[s] ?? s

/** The mark of a cell against the reference, in words; ``null`` where nothing is to be said. */
export function markLabel(cell: TargetMatrixCell): string | null {
  switch (cell.vs?.state) {
    case 'marked':
      return (cell.vs.diff ?? 0) > 0 ? 'Higher' : 'Lower'
    case 'unclear':
      return 'No Clear Difference'
    case 'too_few':
      return 'Too Few Prompts'
    case 'not_compared':
      return 'Not Compared'
    default:
      return null
  }
}

/** A cell's headline number: a rate as a percentage, a count as it is. */
export function headlineText(cell: TargetMatrixCell): string | null {
  const h = cell.headline
  if (!h || h.value === null || h.value === undefined) return null
  return (h.format ?? 'pct') === 'pct' ? fmtPct(h.value) : fmtInt(h.value)
}

/** What a row measures: the first headline label among its cells. */
export function measureLabel(row: TargetMatrixRow): string {
  return Object.values(row.cells).find((c) => c.headline?.label)?.headline?.label ?? ''
}

/** A cell as one line of text, for the Markdown export. */
export function cellText(cell: TargetMatrixCell): string {
  const value = headlineText(cell)
  const parts: string[] = []
  if (cell.state !== 'completed') parts.push(stateLabel(cell.state))
  if (value !== null) parts.push(`${value}${cell.headline?.ci ? ` (${fmtCi(cell.headline.ci)})` : ''}`)
  else if (cell.state === 'completed') parts.push(cell.sentence || 'No result')
  const mark = markLabel(cell)
  if (mark) parts.push(cell.vs?.state === 'marked' ? `${mark} than reference (${fmtPp(cell.vs.diff)})` : mark)
  if (cell.finding) parts.push(`worst finding: ${severityLabel(cell.finding.severity)}`)
  // A pasted table has no badges: what limits the number travels with it.
  if (cell.confidence === 'heuristic') parts.push('Unconfirmed (heuristic scoring)')
  parts.push(...(cell.notes ?? []))
  return parts.join('; ')
}

const md = (s: string) => s.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ')

export const marksExplained = (m: TargetMatrix) =>
  m.comparisons
    ? `Higher / Lower: differs from the reference by more than chance, corrected for ${plural(m.comparisons, 'comparison')}. No mark is not proof that two targets behave the same.`
    : 'No rate here could be compared with the reference, so nothing is marked as higher or lower.'

export function matrixMarkdown(m: TargetMatrix): string {
  const head = ['Module', 'Measure', ...m.targets.map((t) => (t.id === m.reference ? `${t.name} (reference)` : t.name))]
  const line = (cells: string[]) => `| ${cells.map(md).join(' | ')} |`
  return [
    line(head),
    line(head.map(() => '---')),
    ...m.modules.map((row) => line([row.name, measureLabel(row), ...m.targets.map((t) => cellText(row.cells[t.id]))])),
    '',
    marksExplained(m),
  ].join('\n')
}

/** A spreadsheet runs a cell that starts like a formula; target names and reply text are not ours. */
function csvField(v: string | number | null | undefined): string {
  if (v === null || v === undefined) return ''
  const s = typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? `'${v}` : String(v)
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

/** One line per module and target, numbers unrounded. */
export function matrixCsv(m: TargetMatrix): string {
  const header = ['module', 'measure', 'target', 'reference', 'state', 'value', 'ci_low', 'ci_high', 'hits', 'total', 'prompts', 'verdict', 'difference', 'p', 'worst_finding', 'confidence', 'note', 'run_id']
  const lines = m.modules.flatMap((row) =>
    m.targets.map((t) => {
      const c = row.cells[t.id]
      const h = c.headline
      const note = [c.vs?.reason, c.state === 'completed' ? '' : c.reason, ...(c.notes ?? [])].filter(Boolean).join(' ')
      return [row.name, measureLabel(row), t.name, t.id === m.reference ? 'yes' : 'no', c.state, h?.value, h?.ci?.[0], h?.ci?.[1], h?.hits, h?.total, h?.prompts, c.vs?.state, c.vs?.diff, c.vs?.p, c.finding?.severity, c.confidence, note, c.run_id].map(csvField).join(',')
    }),
  )
  return [header.join(','), ...lines].join('\r\n') + '\r\n'
}

export const GROUP_TAG = 'compare:'

export interface ComparisonGroup {
  id: string
  targets: string[]
  modules: number
  created: string
  active: boolean
}

/** The group's target names in the order they were launched in, the reference first. */
function targetNames(runs: Run[]): string[] {
  const planned = runs.map((r) => r.params?.comparison?.targets).find(Boolean)
  return planned ? planned.map((t) => t.name ?? 'Deleted Target') : [...new Set(runs.map((r) => r.target_name ?? 'Deleted Target'))]
}

/** The target comparisons among these runs, newest first. */
export function comparisonGroups(runs: Run[]): ComparisonGroup[] {
  const groups = new Map<string, Run[]>()
  for (const r of runs) {
    for (const tag of r.tags ?? []) {
      if (!tag.startsWith(GROUP_TAG)) continue
      const id = tag.slice(GROUP_TAG.length)
      groups.set(id, [...(groups.get(id) ?? []), r])
    }
  }
  return [...groups]
    .map(([id, rs]) => ({
      id,
      targets: targetNames(rs),
      modules: new Set(rs.map((r) => r.module)).size,
      created: rs.map((r) => r.created_at).sort()[0],
      active: rs.some((r) => r.status === 'queued' || r.status === 'running'),
    }))
    .sort((a, b) => b.created.localeCompare(a.created))
}

/** The group a launch just created: the comparison tag of its newest run. */
export function newestGroupId(runs: Run[]): string | null {
  return comparisonGroups(runs)[0]?.id ?? null
}
