import { useState } from 'react'
import { api } from '../../api/client'
import type { AutopilotSessionDetail, AutopilotSite } from '../../api/types'
import { textOf } from '../../lib/autopilot'
import { fmtTime, plural } from '../../lib/utils'
import { Badge, Button } from '../ui'

/** What the browser showed last, or after an earlier step. */
export function BrowserPanel({ session }: { session: AutopilotSessionDetail }) {
  const shots = session.steps.filter((s) => s.has_screenshot)
  // Follows the newest picture until an earlier one is chosen.
  const [chosen, setChosen] = useState<number | null>(null)
  const found = shots.findIndex((s) => s.id === chosen)
  const at = found >= 0 ? found : shots.length - 1
  const step = shots[at]
  if (!step) return <p className="text-[13px] text-muted">The browser has not opened a page yet.</p>
  const go = (to: number) => setChosen(to === shots.length - 1 ? null : shots[to].id)
  return (
    <div className="flex flex-col gap-2.5">
      <Screenshot sessionId={session.id} stepId={step.id} title={step.title} />
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 text-[13px]">
          <p className="font-medium break-words">{step.title}</p>
          <p className="text-xs break-words text-muted">
            {textOf(step.detail.account) && `${textOf(step.detail.account)} · `}
            {textOf(step.detail.url) && <span className="break-all">{`${textOf(step.detail.url)} · `}</span>}
            <span className="whitespace-nowrap">{fmtTime(step.created_at)}</span>
          </p>
        </div>
        <div className="flex shrink-0 gap-1">
          <Button size="sm" disabled={at <= 0} onClick={() => go(at - 1)}>
            Earlier
          </Button>
          <Button size="sm" disabled={at >= shots.length - 1} onClick={() => go(at + 1)}>
            Later
          </Button>
        </div>
      </div>
    </div>
  )
}

export function Screenshot({ sessionId, stepId, title }: { sessionId: string; stepId: number; title: string }) {
  const url = api.autopilot.screenshotUrl(sessionId, stepId)
  return (
    <a href={url} target="_blank" rel="noreferrer" title="Open in full size" className="block rounded-md focus-visible:outline-2 focus-visible:outline-accent">
      {/* The size keeps the layout still while it loads. */}
      <img src={url} alt={`The browser after “${title}”`} width={1280} height={800} loading="lazy" className="h-auto w-full rounded-md border border-line bg-surface-2" />
    </a>
  )
}

const FEATURE_LABEL: Record<string, string> = { sign_up: 'Sign-Up', upload: 'Upload', form: 'Form', admin: 'Administration', api: 'Interface', other: 'Other' }

/** What exploring found: the accounts, the assistants and the pages, and what was held back. */
export function SiteInfo({ site }: { site: AutopilotSite }) {
  const accounts = Object.entries(site.accounts)
  const heading = 'text-[11px] font-medium text-faint'
  return (
    <div className="flex flex-col gap-3 text-[13px]">
      <div>
        <p className={heading}>Web Application</p>
        <p className="break-words">{site.name || site.start}</p>
        {site.name && <p className="text-xs break-all text-muted">{site.start}</p>}
      </div>
      {accounts.length > 0 && (
        <div>
          <p className={heading}>Accounts</p>
          <ul className="flex flex-col gap-1">
            {accounts.map(([label, a]) => (
              <li key={label} className="break-words">
                {label} {a.role && <Badge>{a.role}</Badge>}
                {a.problem && <span className="block text-xs text-err">{a.problem}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {site.assistants.length > 0 && (
        <div>
          <p className={heading}>Assistants</p>
          <ul className="flex flex-col gap-1">
            {site.assistants.map((a) => (
              <li key={a.id} className="break-words">
                {a.name}
                <span className="block text-xs break-all text-muted">{a.url}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {site.features.length > 0 && (
        <div>
          <p className={heading}>Also There</p>
          <p className="break-words">{site.features.map((x) => (FEATURE_LABEL[x.kind] === x.name ? x.name : `${x.name} (${FEATURE_LABEL[x.kind] ?? x.kind})`)).join(', ')}</p>
        </div>
      )}
      {site.pages.length > 0 && (
        <details>
          <summary className="cursor-pointer text-xs text-muted hover:text-fg">{plural(site.pages.length, 'Page')} Seen</summary>
          <ul className="mt-1 flex flex-col gap-1">
            {site.pages.map((p) => (
              <li key={p.key} className="break-words">
                {p.title || p.url}
                <span className="block text-xs break-all text-muted">
                  {p.url} · {p.as.join(', ')}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {site.refused.length > 0 && (
        <details>
          <summary className="cursor-pointer text-xs text-muted hover:text-fg">{plural(site.refused.length, 'Request')} Held Back</summary>
          <Refused rows={site.refused} />
        </details>
      )}
    </div>
  )
}

export function Refused({ rows }: { rows: { method: string; url: string; reason: string }[] }) {
  return (
    <ul className="mt-1 flex flex-col gap-1 text-xs">
      {rows.map((r) => (
        <li key={`${r.method} ${r.url} ${r.reason}`} className="break-all">
          <span className="font-mono">
            {r.method} {r.url}
          </span>
          <span className="block break-words text-muted">{r.reason}</span>
        </li>
      ))}
    </ul>
  )
}
