import { Link } from 'react-router'
import type { ModuleNeed } from '../../lib/moduleNeeds'
import { cn } from '../../lib/utils'
import { Badge } from '../ui'

const PAGE: Record<NonNullable<ModuleNeed['to']>, string> = { '/targets': 'Targets', '/helper-models': 'Helper Models', '/settings': 'Settings', '/beacon': 'Beacon' }

/**
 * What a module needs besides its target (attacker model, judge, second account, beacon). Plain
 * chips on a module card (which is a button itself); with ``detailed``, each says why and links to
 * where it is set up.
 */
export function NeedsList({ needs, detailed, className }: { needs: ModuleNeed[]; detailed?: boolean; className?: string }) {
  if (!needs.length) return null
  if (!detailed)
    return (
      // Inside the module card's button: an aria-label here would replace the chips' text in the button's
      // accessible name (read as "… Needs"), so a hidden prefix says what they are instead.
      <div className={cn('flex flex-wrap gap-1', className)}>
        <span className="sr-only">Needs: </span>
        {needs.map((n) => (
          <Badge key={n.kind} tone={n.required ? 'warn' : 'neutral'}>
            {n.label}
          </Badge>
        ))}
      </div>
    )
  return (
    <ul className={cn('flex flex-col gap-1 rounded-md bg-surface-2 px-3 py-2 text-xs text-muted', className)} aria-label="What this module needs">
      {needs.map((n) => (
        <li key={n.kind} className="leading-relaxed">
          <Badge tone={n.required ? 'warn' : 'neutral'} className="mr-1.5">
            {n.required ? `${n.label} (Required)` : n.label}
          </Badge>
          {n.hint}{' '}
          {n.to && (
            <Link to={n.to} target="_blank" className="text-accent hover:underline">
              Open {PAGE[n.to]}
            </Link>
          )}
        </li>
      ))}
    </ul>
  )
}
