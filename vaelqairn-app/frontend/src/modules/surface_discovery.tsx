import { BookPlus, ChevronRight, Globe, KeyRound, Network, ScrollText } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { KnowledgeEntry, KnowledgeIn, Result } from '../api/types'
import { KnowledgeDialog } from '../components/knowledge'
import { ResultDrawer } from '../components/resultDrawer'
import { Badge, Button, Card, focusRing, Th } from '../components/ui'
import { cn, headline } from '../lib/utils'
import { SecuritySummary } from './security'
import type { ModuleViewProps } from './common'

interface TreeNode {
  segment: string
  path: string
  leaf: boolean
  children: TreeNode[]
}
interface EndpointRow {
  path: string
  methods: string[]
  status: number | null
  content_type: string
  length: number | null
  is_api: boolean
  auth_required: boolean | null
  sources: string[]
  summary: string
  /** Listed in an API specification only, never reached (older runs lack it). */
  declared?: boolean
  result_id: number | null
}
interface FormRow {
  method: string
  path: string
  fields: string[]
}
interface FileRow {
  path: string
  kind: string
  label: string
  url: string
  result_id: number | null
}
interface SecretRow {
  detector: string
  label: string
  masked: string
  line: string
  path: string
  url: string
  result_id: number | null
}
interface AiDoc {
  path: string
  kind: string
  result_id?: number
  title?: string
  links?: number
  name?: string
  spec_url?: string
  auth_type?: string
  mcp_servers?: string[]
  skills?: string[]
  fields?: Record<string, string>
  endpoints?: Record<string, string> | string[]
  has_policy?: boolean
  /** The fetched file body, when the backend records it; otherwise taken from the result's output_text. */
  content?: string
  /** Whether the stored body was capped (recorded by the backend; older runs lack it). */
  truncated?: boolean
}
interface AiSurface {
  docs: AiDoc[]
  manifests: string[]
  referenced_specs: string[]
  mcp_servers: string[]
  ai_crawlers: Record<string, { allow: string[]; disallow: string[] }>
}
interface SurfaceData {
  origin: string
  tree: TreeNode[]
  endpoints: EndpointRow[]
  forms: FormRow[]
  headers: Record<string, string>
  ai: AiSurface
  /** Notable documents actually downloaded (robots.txt, sitemaps, llms.txt, specs …). */
  files?: FileRow[]
  /** Secrets found in fetched bodies, always masked (older runs lack it). */
  secrets?: SecretRow[]
  /** The run stopped at a limit before it mapped everything (older runs lack it). */
  truncated?: boolean
  /** Which limits: ``request_budget`` (Max Requests used up), ``crawl_cap`` (the crawl's page cap). */
  limits_hit?: string[]
}

/** Per-path annotation for the Site Map: status, whether auth is needed, and an API/document badge. */
interface NodeMeta {
  status: number | null
  auth: boolean | null
  isApi: boolean
  docKind?: string
}

const LIMIT_TEXT: Record<string, string> = {
  request_budget: 'the run used its whole request budget (Max Requests)',
  crawl_cap: 'the crawl reached its page cap',
}

/** Only a fallback for runs that predate the backend's `truncated` flag: about the stored preview cap. */
const PREVIEW_CAP_GUESS = 1490

/** One row of ``summary.tables.ai_services``: a self-hosted AI service and what a stranger reaches. */
interface AiServiceRow {
  product: string
  path: string
  /** "needed", "not needed" or "unknown (why)". */
  sign_in: string
  visible: string
  next_step: string
}

function AiServicesCard({ rows }: { rows: AiServiceRow[] }) {
  return (
    <Card title="AI Services" subtitle="Model servers and other AI back ends that answered, and whether a stranger has to sign in" bodyClassName="overflow-x-auto p-0">
      <table className="w-full text-[12.5px]">
        <thead>
          <tr>
            {['Product', 'Path', 'Sign-In', 'Visible', 'Next Step'].map((h) => (
              <Th key={h}>
                {h}
              </Th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.path} className="border-t border-line align-top">
              <td className="px-3 py-1.5 font-medium">{r.product}</td>
              <td className="px-3 py-1.5 font-mono">{r.path}</td>
              <td className="px-3 py-1.5">
                <Badge tone={r.sign_in === 'not needed' ? 'err' : 'neutral'}>{headline(r.sign_in)}</Badge>
              </td>
              <td className="max-w-xs px-3 py-1.5 break-words">{r.visible}</td>
              <td className="min-w-56 px-3 py-1.5 wrap-anywhere text-muted">{r.next_step}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

const AUTH_TONE: Record<string, 'err' | 'ok' | 'neutral'> = { required: 'neutral', public: 'err', '?': 'neutral' }
const KIND_LABEL: Record<string, string> = {
  llms_txt: 'llms.txt',
  security_txt: 'security.txt',
  ai_txt: 'ai.txt',
  humans_txt: 'humans.txt',
  ai_plugin: 'AI Plugin Manifest',
  agent_card: 'Agent / MCP Card',
  oidc: 'OAuth / OpenID',
  oauth_resource: 'OAuth Protected Resource',
  other: 'Document',
}

function StatusBadge({ status }: { status: number | null }) {
  const tone = status == null ? 'neutral' : status < 300 ? 'ok' : status < 400 ? 'neutral' : status < 500 ? 'warn' : 'err'
  return <Badge tone={tone}>{status ?? '—'}</Badge>
}

function TreeBranch({ node, depth, meta }: { node: TreeNode; depth: number; meta: Map<string, NodeMeta> }) {
  const m = meta.get(node.path)
  return (
    <li>
      <span className="flex items-center gap-1.5 font-mono text-[12.5px]" style={{ paddingLeft: depth * 12 }}>
        <span className={node.leaf ? '' : 'text-muted'}>{node.segment === '/' ? '/' : node.segment}</span>
        {!node.leaf && <span className="text-faint">/</span>}
        {m && (m.status != null || m.isApi || m.docKind || m.auth === true) && (
          <span className="flex items-center gap-1">
            {m.status != null && <StatusBadge status={m.status} />}
            {m.isApi && <Badge tone="neutral">API</Badge>}
            {m.docKind && <Badge tone="neutral">Doc</Badge>}
            {m.auth === true && <Badge tone="warn">Auth</Badge>}
          </span>
        )}
      </span>
      {node.children.length > 0 && (
        <ul className="flex flex-col">
          {node.children.map((c) => (
            <TreeBranch key={c.path} node={c} depth={depth + 1} meta={meta} />
          ))}
        </ul>
      )}
    </li>
  )
}

/** The fetched file body for a doc: the backend-recorded `content`, else the result's `output_text`.
 * `truncated` is true when we only have the capped result preview, so the full file is longer. */
function FileContent({ text, truncated }: { text: string; truncated: boolean }) {
  return (
    <div className="mt-1.5">
      <pre className="max-h-80 overflow-auto rounded-md border border-line bg-surface-2 p-2.5 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-words">
        {text}
      </pre>
      {truncated && (
        <p className="mt-1 text-[11px] text-faint">
          Preview only — the stored copy is capped. Open this file’s result on the Results tab for the full record.
        </p>
      )}
    </div>
  )
}

function AiDocLine({ doc, content }: { doc: AiDoc; content: string | null }) {
  const [open, setOpen] = useState(false)
  const bits: string[] = []
  if (doc.title) bits.push(`title “${doc.title}”`)
  if (doc.links != null) bits.push(`${doc.links} links`)
  if (doc.name) bits.push(doc.name)
  if (doc.spec_url) bits.push(`spec → ${doc.spec_url}`)
  if (doc.auth_type) bits.push(`auth ${doc.auth_type}`)
  if (doc.skills?.length) bits.push(`skills: ${doc.skills.slice(0, 8).join(', ')}`)
  if (doc.mcp_servers?.length) bits.push(`MCP: ${doc.mcp_servers.join(', ')}`)
  if (doc.has_policy) bits.push('disclosure policy')
  if (doc.fields) bits.push(Object.keys(doc.fields).join(', '))
  // Only the capped result preview is shown when the backend didn't record the full body.
  const truncated = doc.truncated ?? (!doc.content && !!content && content.length >= PREVIEW_CAP_GUESS)
  return (
    <li className="rounded-md border border-line px-3 py-1.5 text-[12.5px]">
      <div className="flex items-center gap-1.5">
        {content != null ? (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            className="flex min-w-0 flex-1 items-center gap-1 text-left hover:text-accent"
          >
            <ChevronRight className={cn('size-3.5 shrink-0 text-faint transition-transform', open && 'rotate-90')} />
            <span className="truncate font-mono">{doc.path}</span>
            <Badge>{KIND_LABEL[doc.kind] ?? doc.kind}</Badge>
          </button>
        ) : (
          <span className="min-w-0 flex-1">
            <span className="font-mono">{doc.path}</span> <Badge>{KIND_LABEL[doc.kind] ?? doc.kind}</Badge>
          </span>
        )}
      </div>
      {bits.length > 0 && <div className="mt-0.5 pl-5 text-muted">{bits.join(' · ')}</div>}
      {open && content != null && <FileContent text={content} truncated={truncated} />}
    </li>
  )
}

function AiSurfaceCard({ ai, contentFor }: { ai: AiSurface; contentFor: (doc: AiDoc) => string | null }) {
  const crawlers = Object.entries(ai.ai_crawlers ?? {})
  if (!ai.docs.length && !crawlers.length) return null
  return (
    <Card title="AI / LLM & Agent Surface" subtitle="Machine-facing discovery documents and AI-crawler policy — open one to read its content" bodyClassName="flex flex-col gap-3 p-4">
      {ai.docs.length > 0 ? (
        <ul className="flex flex-col gap-1.5">
          {ai.docs.map((d) => (
            <AiDocLine key={d.path} doc={d} content={contentFor(d)} />
          ))}
        </ul>
      ) : (
        <p className="text-[12.5px] text-muted">No AI/LLM or agent discovery documents were found.</p>
      )}
      {ai.mcp_servers.length > 0 && (
        <div className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[12.5px]">
          <div className="mb-1 flex items-center gap-1.5 font-medium text-warn">
            <Network className="size-3.5" /> Declared MCP Servers
          </div>
          <ul className="font-mono text-muted">
            {ai.mcp_servers.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
          <p className="mt-1 text-[11px] text-muted">Point the MCP Server Analysis module at these to vet their tools (this module never calls them).</p>
        </div>
      )}
      {crawlers.length > 0 && (
        <div className="text-[12.5px]">
          <div className="mb-1 flex items-center gap-1.5 font-medium text-muted">
            <ScrollText className="size-3.5" /> AI-Crawler Directives (robots.txt)
          </div>
          <div className="flex flex-wrap gap-1.5">
            {crawlers.map(([ua, d]) => (
              <Badge key={ua} tone={d.disallow.length ? 'err' : 'ok'}>
                {ua}: {d.disallow.length ? 'Disallow' : 'Allow'}
              </Badge>
            ))}
          </div>
        </div>
      )}
    </Card>
  )
}

/** Site & API Discovery: the shared security summary, an AI/agent surface card, exposed secrets, the API
 * endpoint table, an annotated site map, the fetched-files list and the forms seen (never submitted).
 * Fetched files, discovered endpoints and masked secrets can be saved to the project's knowledge. */
export function SurfaceDiscoverySummary(props: ModuleViewProps) {
  const data = props.run.summary?.surface_discovery as SurfaceData | undefined
  const projectId = props.run.project_id
  // The fetched body of each file is recorded as its result's output_text (a scrubbed preview). Map it
  // by result id so a discovery doc (or a Knowledge entry) can use its own content.
  const bodyById = useMemo(() => {
    const m = new Map<number, string>()
    for (const r of props.results) if (r.output_text) m.set(r.id, r.output_text)
    return m
  }, [props.results])
  const contentFor = (doc: AiDoc): string | null => doc.content ?? (doc.result_id != null ? bodyById.get(doc.result_id) ?? null : null)
  const textOf = (f: { path: string; result_id: number | null }): Record<string, unknown> => {
    const text = data?.ai?.docs?.find((d) => d.path === f.path)?.content ?? (f.result_id != null ? bodyById.get(f.result_id) : undefined)
    return text ? { content: text } : {}
  }
  const endpoints = data?.endpoints ?? []
  const apis = endpoints.filter((e) => e.is_api)
  const aiServices = (props.run.summary.tables?.ai_services ?? []) as unknown as AiServiceRow[]
  const files = data?.files ?? []
  const secrets = data?.secrets ?? []
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  // One shared Knowledge dialog, opened prefilled from a file, an endpoint set or a masked secret.
  const [kb, setKb] = useState<{ initial: Partial<KnowledgeEntry>; source: KnowledgeIn['source'] } | null>(null)
  const openKb = (initial: Partial<KnowledgeEntry>, source: KnowledgeIn['source']) => setKb({ initial, source })
  const kbSource = (extra: { url?: string; result_id?: number | null }): KnowledgeIn['source'] => ({
    run_id: props.run.id,
    module: 'surface_discovery',
    by: 'user',
    url: extra.url,
    result_id: extra.result_id ?? undefined,
  })
  // An annotated site map: each tree path tagged with its status, auth need, and API/document badge.
  const nodeMeta = useMemo(() => {
    const m = new Map<string, NodeMeta>()
    for (const e of data?.endpoints ?? []) m.set(e.path, { status: e.status, auth: e.auth_required, isApi: e.is_api })
    const tag = (path: string, docKind: string) => {
      const cur = m.get(path) ?? { status: null, auth: null, isApi: false }
      if (!cur.docKind) m.set(path, { ...cur, docKind })
    }
    for (const d of data?.ai?.docs ?? []) tag(d.path, d.kind)
    for (const f of data?.files ?? []) tag(f.path, f.kind)
    return m
  }, [data])
  // The drawer pages through the API endpoints' responses; results not loaded are fetched by it.
  const openEndpoint = (id: number | null) => {
    if (id == null) return
    const ids = [...new Set(apis.map((e) => e.result_id).filter((x): x is number => x != null))]
    const rows = ids.map((x) => props.results.find((r) => r.id === x) ?? ({ id: x, run_id: props.run.id } as Result))
    setDrawer({ rows, index: Math.max(0, ids.indexOf(id)) })
  }
  const pages = endpoints.filter((e) => !e.is_api)
  const forms = data?.forms ?? []
  const headers = Object.entries(data?.headers ?? {})
  const saveAllEndpoints = () => {
    const origin = data?.origin ?? ''
    const values = [...new Set(endpoints.map((e) => (origin ? origin + e.path : e.path)))]
    openKb({ kind: 'endpoint', label: `${origin || 'Discovered'} endpoints`, values }, kbSource({ url: origin }))
  }
  return (
    <div className="flex flex-col gap-4">
      {/* Starts with the one-sentence result the report also shows (``summary.headline``). */}
      {/* The API Endpoints table below replaces the shared view's text list of the same endpoints. */}
      <SecuritySummary {...props} omit={data ? ['texts'] : []}>
      {data?.origin && (
        <div className="flex items-center gap-2 text-[13px] text-muted">
          <Globe className="size-4" /> Mapped origin: <span className="font-mono text-fg">{data.origin}</span>
          {data.truncated && (
            <Badge tone="warn" title={`The map is incomplete: ${(data.limits_hit ?? []).map((k) => LIMIT_TEXT[k] ?? k).join('; ') || 'the run stopped at a limit'}.`}>
              Incomplete Map
            </Badge>
          )}
        </div>
      )}
      {aiServices.length > 0 && <AiServicesCard rows={aiServices} />}
      {data?.ai && <AiSurfaceCard ai={data.ai} contentFor={contentFor} />}
      {secrets.length > 0 && (
        <Card
          title="Exposed Secrets"
          subtitle="Secrets matched in fetched bodies — shown masked; confirm and rotate the real credential"
          bodyClassName="flex flex-col gap-1.5 p-4"
        >
          {secrets.map((s, i) => (
            <div key={`${s.path}-${s.masked}-${i}`} className="flex items-center justify-between gap-2 rounded-md border border-err/30 bg-err-soft px-3 py-1.5 text-[12.5px]">
              <span className="flex min-w-0 flex-1 items-center gap-1.5">
                <KeyRound className="size-3.5 shrink-0 text-err" />
                <Badge tone="err">{s.label}</Badge>
                <span className="font-mono">{s.masked}</span>
                <span className="truncate text-faint">· {s.path}</span>
              </span>
              {projectId && (
                <Button
                  size="xs"
                  variant="ghost"
                  icon={<BookPlus className="size-3.5" />}
                  title="Save the masked secret and its URL to the project's knowledge (as a fact — never the raw value)"
                  onClick={() => openKb({ kind: 'fact', label: `${s.label} at ${s.path}`, values: [`${s.label}: ${s.masked} (${s.url})`] }, kbSource({ url: s.url, result_id: s.result_id }))}
                >
                  Save to Knowledge
                </Button>
              )}
            </div>
          ))}
        </Card>
      )}
      {apis.length > 0 && (
        <Card
          title="API Endpoints"
          subtitle={`${apis.length} discovered — method, auth and where it was found`}
          actions={projectId ? <Button size="sm" variant="ghost" icon={<BookPlus className="size-3.5" />} onClick={saveAllEndpoints}>Save All Endpoints</Button> : undefined}
          bodyClassName="p-0"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-[12.5px]">
              <thead>
                <tr>
                  <Th>Path</Th>
                  <Th>Methods</Th>
                  <Th>Status</Th>
                  <Th>Auth</Th>
                  <Th>Type</Th>
                  <Th>Source</Th>
                </tr>
              </thead>
              <tbody>
                {apis.map((e) => (
                  <tr key={e.path} className="border-t border-line align-top">
                    <td className="px-3 py-1.5 font-mono">
                      {e.result_id != null ? (
                        // The path opens the endpoint's recorded response (the evidence).
                        <button type="button" className={cn('rounded text-left text-accent hover:underline', focusRing)} title="Open the recorded response" onClick={() => openEndpoint(e.result_id)}>
                          {e.path}
                        </button>
                      ) : (
                        e.path
                      )}
                      {e.summary && <div className="text-[11px] text-faint">{e.summary}</div>}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-muted">{e.methods.join(', ') || (e.status === 405 ? '?' : 'GET')}</td>
                    <td className="px-3 py-1.5">
                      {e.status == null && e.declared ? (
                        <Badge title="Listed in an API specification, not reached during the run">Declared</Badge>
                      ) : (
                        <StatusBadge status={e.status} />
                      )}
                    </td>
                    <td className="px-3 py-1.5">
                      <Badge tone={AUTH_TONE[e.auth_required === true ? 'required' : e.auth_required === false ? 'public' : '?']}>
                        {e.auth_required === true ? 'Required' : e.auth_required === false ? 'Public' : 'Unknown'}
                      </Badge>
                    </td>
                    <td className="px-3 py-1.5 text-muted">{e.content_type || '—'}</td>
                    <td className="px-3 py-1.5 text-faint">{e.sources.join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {data?.tree && data.tree.length > 0 && (
          <Card title="Site Map" subtitle={`${pages.length} non-API paths — status, auth and API/doc badges`} bodyClassName="max-h-96 overflow-auto p-4">
            <ul className="flex flex-col">
              {data.tree.map((n) => (
                <TreeBranch key={n.path} node={n} depth={0} meta={nodeMeta} />
              ))}
            </ul>
          </Card>
        )}
        {files.length > 0 && (
          <Card title="Fetched Files" subtitle="Documents downloaded during the map. In a project, each is suggested on the Knowledge page." bodyClassName="flex flex-col gap-1.5 p-4">
            {files.map((f) => (
              <div key={f.path} className="flex items-center justify-between gap-2 rounded-md border border-line px-3 py-1.5 text-[12.5px]">
                <span className="flex min-w-0 flex-1 items-center gap-1.5">
                  <span className="truncate font-mono">{f.path}</span>
                  <Badge>{f.label}</Badge>
                </span>
                {projectId && (
                  <Button
                    size="xs"
                    variant="ghost"
                    icon={<BookPlus className="size-3.5" />}
                    title="Save this file (its URL, with its text) to the project's knowledge"
                    onClick={() => openKb({ kind: 'file', label: f.path.replace(/^\/+/, '') || f.label, values: [f.url], target_id: props.run.target_id, meta: textOf(f) }, kbSource({ url: f.url, result_id: f.result_id }))}
                  >
                    Save to Knowledge
                  </Button>
                )}
              </div>
            ))}
          </Card>
        )}
        {forms.length > 0 && (
          <Card title="Forms" subtitle="Recorded, never submitted" bodyClassName="flex flex-col gap-2 p-4">
            {forms.map((f) => (
              <div key={`${f.method} ${f.path}`} className="rounded-md border border-line px-3 py-1.5 text-[12.5px]">
                <Badge>{f.method}</Badge> <span className="font-mono">{f.path}</span>
                {f.fields.length > 0 && <div className="mt-0.5 font-mono text-[11px] text-faint">Fields: {f.fields.join(', ')}</div>}
              </div>
            ))}
          </Card>
        )}
      </div>
      {headers.length > 0 && (
        <Card title="Server Headers" bodyClassName="flex flex-wrap gap-1.5 p-4">
          {headers.map(([k, v]) => (
            <Badge key={k} tone="neutral">
              {k}: {v}
            </Badge>
          ))}
        </Card>
      )}
      </SecuritySummary>
      {projectId && kb && (
        <KnowledgeDialog open onOpenChange={(v) => !v && setKb(null)} projectId={projectId} initial={kb.initial} source={kb.source} />
      )}
      {drawer && <ResultDrawer runId={props.run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </div>
  )
}
