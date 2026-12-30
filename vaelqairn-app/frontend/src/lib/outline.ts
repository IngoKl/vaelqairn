/** How a target works (``connectors/outline.py``), prepared for display. Pure helpers. */

/** ``login``: once, before anything else; ``start``: before each new conversation; ``message``: a message, the first of
 *  a conversation when there are ``later`` steps; ``later``: each message after it; ``inspect``: during a run on a
 *  system that takes no messages. */
export type OutlinePhase = 'login' | 'start' | 'message' | 'later' | 'inspect'

export interface OutlineRequest {
  method: string
  url: string
  headers: Record<string, string>
  query: Record<string, string>
  body_format: string
  body: unknown
}

export interface OutlineRead {
  name: string
  path: string
  /** The placeholder that sends the value on; '' when nothing does. */
  placeholder: string
}

export interface OutlineStep {
  phase: OutlinePhase
  title: string
  detail: string
  request: OutlineRequest | null
  frame: unknown
  reads: OutlineRead[]
}

export interface OutlineFact {
  key: string
  label: string
  value: string
  state: 'good' | 'limit' | 'info'
  hint: string
  /** The settings group of the editor that decides it. */
  group: string
}

export interface TargetOutline {
  summary: string
  steps: OutlineStep[]
  facts: OutlineFact[]
}

export interface PhaseGroup {
  phase: OutlinePhase
  title: string
  /** Steps with their number in the whole outline, from 1. */
  steps: { n: number; step: OutlineStep }[]
}

const PHASES: readonly OutlinePhase[] = ['login', 'start', 'message', 'later', 'inspect']

/** The steps under the headings of when they happen. */
export function phaseGroups(steps: readonly OutlineStep[]): PhaseGroup[] {
  const later = steps.some((s) => s.phase === 'later')
  const titles: Record<OutlinePhase, string> = {
    login: 'Once per Run',
    start: 'For Each New Conversation',
    message: later ? 'First Message' : 'Each Message',
    later: 'Each Later Message',
    inspect: 'During a Run',
  }
  const numbered = steps.map((step, i) => ({ n: i + 1, step }))
  return PHASES.map((phase) => ({ phase, title: titles[phase], steps: numbered.filter((s) => s.step.phase === phase) })).filter((g) => g.steps.length > 0)
}

/** The numbers of the steps that send ``placeholder``. */
export function usedIn(placeholder: string, steps: readonly OutlineStep[]): number[] {
  if (!placeholder) return []
  return steps.flatMap((s, i) => (JSON.stringify([s.request, s.frame]).includes(placeholder) ? [i + 1] : []))
}

/** A body or frame as text: JSON indented, text as it is. */
export function payloadText(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2)
}

/** An address as its host, which steps of one target mostly share, and the part that tells them apart. */
export function splitUrl(url: string): { host: string; path: string } {
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]+)(.*)$/i.exec(url)
  return m ? { host: m[1], path: m[2] || '/' } : { host: '', path: url }
}

/** "step 2", "steps 2 and 4". */
export function stepsText(numbers: readonly number[]): string {
  if (numbers.length < 2) return `step ${numbers[0] ?? ''}`
  return `steps ${numbers.slice(0, -1).join(', ')} and ${numbers[numbers.length - 1]}`
}
