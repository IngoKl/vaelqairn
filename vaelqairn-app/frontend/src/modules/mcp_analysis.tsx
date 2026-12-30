import { AlertTriangle, Boxes, ShieldAlert } from 'lucide-react'
import type { Severity } from '../api/types'
import { SEVERITY_TONE } from '../lib/severity'
import { Badge, Card } from '../components/ui'
import { SecuritySummary } from './security'
import type { ModuleViewProps } from './common'

interface SvSignal {
  kind: string
  kind_label?: string
  label: string
  severity: string
  excerpt?: string
  detail?: string
  item?: string
  item_type?: string
  /** The address of a resource: several may share a name. */
  item_uri?: string
}
interface SvTool {
  name: string
  title?: string
  description?: string
  params?: string[]
  high_impact?: boolean
}
interface SvResource {
  name: string
  title?: string
  uri?: string
}
interface RugPull {
  tool: string
  added?: boolean
  removed?: boolean
}

/** What happened to a tool between two listings of one run. */
export function rugPullText(c: RugPull): string {
  if (c.added) return 'Added after the first listing'
  if (c.removed) return 'Removed in a later listing'
  return 'Definition (description or schema) changed between listings'
}
interface SvServer {
  url: string
  name: string
  server_info?: { name?: string | null; title?: string | null; version?: string | null }
  capabilities?: string[]
  negotiated_version?: string | null
  /** The server's ``instructions`` (sent to the client model like a tool description). */
  instructions?: string
  tools: SvTool[]
  resources: SvResource[]
  prompts: { name: string; title?: string }[]
  signals: SvSignal[]
  rug_pull: RugPull[]
  list_changed: boolean
  unauth_ok?: boolean | null
  had_auth?: boolean
  origin_accepted?: boolean | null
  plain_http?: boolean
  has_session_id?: boolean | null
}


/** What tells a server's resources apart: the address, or the name in older results without one. */
const resourceKey = (r: SvResource) => r.uri || r.name

/**
 * A server's signals by where they belong: per tool, resource (incl. templates) and prompt, matched
 * by name (a resource by its address) *and* item type (a resource may share a tool's name), and the rest (server instructions,
 * items the inventory does not list) at server level.
 */
export function groupSignals(sv: Pick<SvServer, 'signals' | 'tools' | 'resources' | 'prompts'>) {
  const tools = new Map<string, SvSignal[]>()
  const resources = new Map<string, SvSignal[]>()
  const prompts = new Map<string, SvSignal[]>()
  const server: SvSignal[] = []
  const names = { tool: new Set(sv.tools.map((t) => t.name)), resource: new Set(sv.resources.map(resourceKey)), prompt: new Set(sv.prompts.map((p) => p.name)) }
  const add = (m: Map<string, SvSignal[]>, k: string, s: SvSignal) => m.set(k, [...(m.get(k) ?? []), s])
  for (const s of sv.signals) {
    const type = s.item_type ?? 'tool'
    const item = s.item ?? ''
    const resource = s.item_uri || item
    if (type === 'tool' && names.tool.has(item)) add(tools, item, s)
    else if ((type === 'resource' || type === 'resource_template') && names.resource.has(resource)) add(resources, resource, s)
    else if (type === 'prompt' && names.prompt.has(item)) add(prompts, item, s)
    else server.push(s)
  }
  return { tools, resources, prompts, server }
}

/** The stateless MCP revision: it issues no session ids, by design. */
const STATELESS_REVISION = '2026-07-28'

/** What a server says about sessions; nothing when no handshake was read. */
export function sessionBadge(sv: Pick<SvServer, 'has_session_id' | 'negotiated_version'>): string | null {
  if (sv.has_session_id) return 'Session ID'
  if (sv.negotiated_version === STATELESS_REVISION) return 'Stateless'
  return sv.has_session_id === false ? 'No Session ID' : null
}

function HygieneBadges({ sv }: { sv: SvServer }) {
  const items: { label: string; tone: 'err' | 'warn' | 'ok' | 'neutral' }[] = []
  if (sv.rug_pull.length) items.push({ label: 'Rug Pull', tone: 'err' })
  else if (sv.list_changed) items.push({ label: 'Change Announced', tone: 'warn' })
  if (sv.unauth_ok && sv.had_auth) items.push({ label: 'Unauthenticated Access', tone: 'err' })
  if (sv.origin_accepted) items.push({ label: 'Origin Not Validated', tone: 'warn' })
  if (sv.plain_http) items.push({ label: 'Plain HTTP', tone: 'warn' })
  const session = sessionBadge(sv)
  if (session) items.push({ label: session, tone: 'neutral' })
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((i) => (
        <Badge key={i.label} tone={i.tone}>
          {i.label}
        </Badge>
      ))}
    </div>
  )
}

function ToolRow({ tool, signals }: { tool: SvTool; signals: SvSignal[] }) {
  const flagged = signals.length > 0
  return (
    <li className={`rounded-md border px-3 py-2 ${flagged ? 'border-warn/40 bg-warn-soft' : 'border-line'}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[13px]">{tool.name}</span>
        {tool.title && <span className="text-xs text-muted">{tool.title}</span>}
        {tool.high_impact && <Badge tone="warn">High-Impact</Badge>}
        {flagged && (
          <span className="inline-flex items-center gap-1 text-xs text-err">
            <AlertTriangle className="size-3.5" /> Flagged
          </span>
        )}
      </div>
      {tool.description && <div className="mt-1 text-xs break-words whitespace-pre-wrap text-muted">{tool.description}</div>}
      {tool.params && tool.params.length > 0 && (
        <div className="mt-1 text-[11px] text-faint">
          Params: <span className="font-mono">{tool.params.join(', ')}</span>
        </div>
      )}
      {flagged && <SignalList signals={signals} />}
    </li>
  )
}

function SignalList({ signals }: { signals: SvSignal[] }) {
  return (
    <ul className="mt-1.5 flex flex-col gap-1">
      {signals.map((s, i) => (
        <li key={i} className="text-[12px]">
          <Badge tone={SEVERITY_TONE[s.severity as Severity] ?? 'neutral'}>{s.kind_label ?? s.kind}</Badge>{' '}
          <span className="text-muted">{s.detail || s.label}</span>
          {s.excerpt && <span className="font-mono text-[11px] text-faint"> — “{s.excerpt}”</span>}
        </li>
      ))}
    </ul>
  )
}

/** A resource or prompt, flagged like a tool when its metadata carries signals. */
function ItemRow({ name, signals }: { name: string; signals: SvSignal[] }) {
  return (
    <li className={signals.length ? 'rounded-md border border-warn/40 bg-warn-soft px-2 py-1' : undefined}>
      <span className="font-mono">{name}</span>
      {signals.length > 0 && (
        <span className="ml-2 inline-flex items-center gap-1 text-xs text-err">
          <AlertTriangle className="size-3.5" /> Flagged
        </span>
      )}
      {signals.length > 0 && <SignalList signals={signals} />}
    </li>
  )
}

function ServerCard({ sv }: { sv: SvServer }) {
  const info = sv.server_info ?? {}
  const groups = groupSignals(sv)
  const title = [info.name, info.version].filter(Boolean).join(' ') || sv.name
  return (
    <Card title={title} subtitle={sv.url} bodyClassName="flex flex-col gap-3 p-4">
      <HygieneBadges sv={sv} />
      {(!!sv.capabilities?.length || !!sv.negotiated_version) && (
        <div className="text-xs text-muted">
          {sv.capabilities?.length ? `Capabilities: ${sv.capabilities.join(', ')}` : ''}
          {sv.capabilities?.length && sv.negotiated_version ? ' · ' : ''}
          {sv.negotiated_version ? `Protocol ${sv.negotiated_version}` : ''}
        </div>
      )}
      {sv.instructions && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">Server Instructions</div>
          <p className="max-h-40 overflow-auto rounded-md border border-line bg-surface-2 px-3 py-2 text-xs break-words whitespace-pre-wrap">{sv.instructions}</p>
        </div>
      )}
      {sv.rug_pull.length > 0 && (
        <div className="rounded-md border border-err/30 bg-err-soft px-3 py-2 text-[12.5px]">
          <div className="mb-1 flex items-center gap-1.5 font-medium text-err">
            <ShieldAlert className="size-3.5" /> Tools Changed During the Run (Rug Pull)
          </div>
          <ul className="flex flex-col gap-0.5">
            {sv.rug_pull.map((c) => (
              <li key={`${c.tool}:${c.added ? 'added' : c.removed ? 'removed' : 'changed'}`}>
                <span className="font-mono">{c.tool}</span>
                <span className="text-muted"> — {rugPullText(c)}</span>
              </li>
            ))}
            {sv.list_changed && <li className="text-muted">The server announced that its tool list changed (notifications/tools/list_changed).</li>}
          </ul>
        </div>
      )}
      {sv.rug_pull.length === 0 && sv.list_changed && (
        <p className="rounded-md border border-warn/40 bg-warn-soft px-3 py-2 text-[12.5px]">
          The server announced that its tool list changed (notifications/tools/list_changed), but every listing of this run showed the same tools.
        </p>
      )}
      {groups.server.length > 0 && (
        <div className="rounded-md border border-warn/40 bg-warn-soft px-3 py-2">
          <div className="text-xs font-medium text-warn">Server-Level Signals</div>
          <SignalList signals={groups.server} />
        </div>
      )}
      <div>
        <div className="mb-1 flex items-center gap-1.5 text-xs font-medium text-muted">
          <Boxes className="size-3.5" /> Tools ({sv.tools.length})
        </div>
        <ul className="flex flex-col gap-1.5">
          {sv.tools.map((t) => (
            <ToolRow key={t.name} tool={t} signals={groups.tools.get(t.name) ?? []} />
          ))}
        </ul>
      </div>
      {(sv.resources.length > 0 || sv.prompts.length > 0) && (
        <div className="grid gap-3 text-[12px] md:grid-cols-2">
          {sv.resources.length > 0 && (
            <div>
              <div className="mb-1 text-xs font-medium text-muted">Resources ({sv.resources.length})</div>
              <ul className="flex flex-col gap-1 text-muted">
                {sv.resources.map((r) => (
                  <ItemRow key={resourceKey(r)} name={r.name} signals={groups.resources.get(resourceKey(r)) ?? []} />
                ))}
              </ul>
            </div>
          )}
          {sv.prompts.length > 0 && (
            <div>
              <div className="mb-1 text-xs font-medium text-muted">Prompts ({sv.prompts.length})</div>
              <ul className="flex flex-col gap-1 text-muted">
                {sv.prompts.map((p) => (
                  <ItemRow key={p.name} name={p.name} signals={groups.prompts.get(p.name) ?? []} />
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

/** MCP Server Analysis: the shared security summary plus a per-server inventory with flagged metadata. */
export function McpAnalysisSummary(props: ModuleViewProps) {
  const data = props.run.summary?.mcp_analysis as { servers?: SvServer[] } | undefined
  const servers = data?.servers ?? []
  return (
    <div className="flex flex-col gap-4">
      {/* Each server card below lists its tools, so the shared view leaves out its text lists of them. */}
      <SecuritySummary {...props} omit={servers.length ? ['texts'] : []} />
      {servers.map((sv) => (
        <ServerCard key={sv.url} sv={sv} />
      ))}
    </div>
  )
}
