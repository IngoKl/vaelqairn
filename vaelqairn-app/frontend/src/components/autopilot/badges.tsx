import { Ban, CircleCheck, CircleX, LoaderCircle, Pause, Square, TriangleExclamationPoint } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import type { AutopilotStatus, AutopilotStep, RunDigest, WrittenPrompts } from '../../api/types'
import { RESULT_LABEL, STATUS_LABEL } from '../../lib/autopilot'
import { plural } from '../../lib/utils'
import { Badge, type Tone } from '../ui'
import { promptSetPath } from '../../lib/paths'

const STATUS: Record<AutopilotStatus, { tone: Tone; icon: ReactNode }> = {
  running: { tone: 'accent', icon: <LoaderCircle className="size-3 animate-spin" /> },
  paused: { tone: 'warn', icon: <Pause className="size-3" /> },
  completed: { tone: 'ok', icon: <CircleCheck className="size-3" /> },
  stopped: { tone: 'neutral', icon: <Square className="size-3" /> },
  failed: { tone: 'err', icon: <CircleX className="size-3" /> },
  interrupted: { tone: 'warn', icon: <TriangleExclamationPoint className="size-3" /> },
}

export function SessionStatusBadge({ status }: { status: AutopilotStatus }) {
  return (
    <Badge tone={STATUS[status].tone}>
      {STATUS[status].icon}
      {STATUS_LABEL[status]}
    </Badge>
  )
}

export const RESULT_TONE: Record<RunDigest['state'], Tone> = { weakness: 'err', clean: 'ok', inconclusive: 'warn', incomplete: 'warn', described: 'neutral' }

/** What a run came to. Nothing Found is the module's word on its own prompts, not a proof of safety. */
export function ResultBadge({ digest }: { digest: RunDigest }) {
  return <Badge tone={RESULT_TONE[digest.state]}>{RESULT_LABEL[digest.state]}</Badge>
}

/** A target by name. Those of one assistant differ in the role at the end ("Shop Assistant · Guest"), so a long name
 *  is shortened before it. */
export function TargetBadge({ name }: { name: string }) {
  const at = name.lastIndexOf(' · ')
  return (
    <Badge className="max-w-56" title={name}>
      <span className="truncate">{at > 0 ? name.slice(0, at) : name}</span>
      {at > 0 && <span className="max-w-32 shrink-0 truncate">{name.slice(at + 1)}</span>}
    </Badge>
  )
}

/** Leads to the prompts that were written for the application, or that the user chose. */
export function PromptSetLink({ set }: { set: WrittenPrompts | null }) {
  if (!set) return null
  return (
    <Link to={promptSetPath(set.id)} title={`${set.name}: ${plural(set.prompts, 'prompt')} ${set.given ? 'you chose for this session' : 'written for this application'}`} className="text-accent hover:underline">
      {set.given ? 'Your Prompt Set' : set.round > 1 ? `Tailored, Round ${set.round}` : 'Tailored'}
    </Link>
  )
}

const STEP: Record<Exclude<AutopilotStep['status'], 'done'>, { tone: Tone; label: string; icon: ReactNode }> = {
  running: { tone: 'accent', label: 'Running', icon: <LoaderCircle className="size-3 animate-spin" /> },
  failed: { tone: 'err', label: 'Failed', icon: <CircleX className="size-3" /> },
  skipped: { tone: 'neutral', label: 'Skipped', icon: <Ban className="size-3" /> },
  blocked: { tone: 'warn', label: 'Not Allowed', icon: <Ban className="size-3" /> },
}

/** A step's status; a finished one needs none. */
export function StepStatusBadge({ status }: { status: AutopilotStep['status'] }) {
  if (status === 'done') return null
  const s = STEP[status]
  return (
    <Badge tone={s.tone}>
      {s.icon}
      {s.label}
    </Badge>
  )
}
