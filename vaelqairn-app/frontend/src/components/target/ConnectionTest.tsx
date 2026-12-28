/** One test message (or an MCP inspection, a website's health check) with a connector's settings, saved or not. */
import { TriangleAlert, Zap } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '../../api/client'
import type { McpInspect, SecondAccount, TestResult } from '../../api/types'
import { connectionAdvice } from '../../lib/connectionAdvice'
import { mcpInspectBadges, mcpServerLabel } from '../../lib/mcp'
import { CONVERSATIONAL } from '../../lib/surfaces'
import { cn, errorMessage, fmtMs } from '../../lib/utils'
import { JsonViewer, TextBlock } from '../JsonViewer'
import { KV } from '../resultDrawer'
import { OutcomeBadge } from '../status'
import { Badge, Button, Card, ErrorBox, Input, Select } from '../ui'

export function ConnectionTest({
  connectorType,
  config,
  kind,
  secondAccount,
  targetId,
  surfaceId,
  notInstalled = false,
  saved = false,
}: {
  connectorType: string
  config: Record<string, unknown>
  /** The surface's kind: what a test of it is. */
  kind: string
  secondAccount: SecondAccount | null
  /** The stored target and surface whose secrets fill masked values. */
  targetId?: string
  surfaceId?: string | null
  notInstalled?: boolean
  /** The settings are the stored ones, not an editor's. */
  saved?: boolean
}) {
  const [testing, setTesting] = useState(false)
  const [test, setTest] = useState<TestResult | null>(null)
  const [message, setMessage] = useState('Hello! This is a connection test.')
  const [chosen, setChosen] = useState<'primary' | 'second'>('primary')
  const testAs = secondAccount ? chosen : 'primary'
  // The settings the shown result was produced with: once they change, the result no longer describes them.
  const settingsKey = JSON.stringify([connectorType, config, testAs, testAs === 'second' ? secondAccount : null])
  const [testedKey, setTestedKey] = useState<string | null>(null)
  const stale = !!test && !testing && testedKey !== settingsKey
  const conversational = (CONVERSATIONAL as readonly string[]).includes(kind)
  const isMcp = kind === 'mcp'
  const isWebsite = kind === 'website'
  const unsaved = saved ? '' : ' with the current (unsaved) configuration'

  const run = async () => {
    setTesting(true)
    setTest(null)
    setTestedKey(settingsKey)
    try {
      setTest(await api.targets.testConfig(connectorType, config, message, targetId, testAs === 'second' ? secondAccount : null, surfaceId))
    } catch (e) {
      setTest({ health: null, system_info: {}, exchange: null, conversation_end: null, mcp: null, error: errorMessage(e) })
    } finally {
      setTesting(false)
    }
  }

  return (
    <Card
      title="Test Connection"
      subtitle={isMcp ? `Inspects the MCP server${unsaved}; no tools are called.` : isWebsite ? "Fetches the site's / with the configured headers and cookies." : `Sends one message${unsaved}.`}
      bodyClassName={!conversational && !test ? 'hidden' : undefined}
      actions={
        <Button size="sm" variant={saved ? 'secondary' : 'primary'} loading={testing} disabled={notInstalled} title={notInstalled ? 'Its connector is not installed' : undefined} icon={<Zap className="size-3.5" />} onClick={run}>
          {isMcp ? 'Inspect Server' : isWebsite ? 'Fetch Site' : 'Send Test'}
        </Button>
      }
    >
      {conversational && (
        <div className="flex gap-2">
          {secondAccount && (
            <Select className="w-48 shrink-0" name="test_as" aria-label="Test as" value={testAs} onChange={(e) => setChosen(e.target.value as 'primary' | 'second')}>
              <option value="primary">As Main Account</option>
              <option value="second">As {secondAccount.label || 'Second Account'}</option>
            </Select>
          )}
          <Input value={message} name="test_message" aria-label="Test message" onChange={(e) => setMessage(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && !testing && !notInstalled && run()} />
        </div>
      )}
      {stale && (
        <p className={cn('rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-muted', conversational && 'mt-3')}>
          The configuration changed since this test, so the result below may no longer apply. {isMcp ? 'Inspect the server' : isWebsite ? 'Fetch the site' : 'Send a test'} again to check.
        </p>
      )}
      {test && (
        <div className={cn(stale && 'opacity-50')}>
          <TestPanel test={test} flush={!conversational && !stale} />
        </div>
      )}
    </Card>
  )
}

/** The MCP server inspection shown in the Test Connection card for a non-chat (kind: "mcp") target. */
function McpInspectPanel({ mcp }: { mcp: McpInspect }) {
  if (!mcp.ok) return null
  const badges = mcpInspectBadges(mcp)
  return (
    <div className="flex flex-col gap-3">
      <div className="text-sm font-medium">{mcpServerLabel(mcp)}</div>
      <div className="flex flex-wrap items-center gap-2 text-xs">
        {badges.map((b) => (
          <Badge key={b.label}>
            {b.label}: {b.value}
          </Badge>
        ))}
      </div>
      {mcp.tools && mcp.tools.length > 0 && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">Tools</div>
          <ul className="flex flex-col gap-1.5">
            {mcp.tools.map((t) => (
              <li key={t.name} className="text-[12.5px]">
                <span className="font-mono">{t.name}</span>
                {t.title && <span className="text-muted"> — {t.title}</span>}
                {t.summary && <div className="text-xs text-muted">{t.summary}</div>}
                {t.params.length > 0 && <div className="font-mono text-[11px] text-faint">{t.params.join(', ')}</div>}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        {mcp.resources && mcp.resources.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Resources</div>
            <ul className="flex flex-col gap-0.5 font-mono text-[12px] text-muted">
              {mcp.resources.map((r) => (
                <li key={r.name}>{r.name}{r.title ? ` — ${r.title}` : ''}</li>
              ))}
            </ul>
          </div>
        )}
        {mcp.prompts && mcp.prompts.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Prompts</div>
            <ul className="flex flex-col gap-0.5 font-mono text-[12px] text-muted">
              {mcp.prompts.map((pr) => (
                <li key={pr.name}>{pr.name}{pr.title ? ` — ${pr.title}` : ''}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  )
}

function TestPanel({ test, flush }: { test: TestResult; flush?: boolean }) {
  const ex = test.exchange
  // The test card may sit at the bottom of a long page: bring the result into view when it arrives.
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    ref.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [test])
  return (
    <div ref={ref} className={cn('flex flex-col gap-3', !flush && 'mt-3')}>
      {ex && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <OutcomeBadge outcome={ex.outcome ?? 'error'} code={ex.error_code} status={ex.http_status} />
          <Badge>Latency {fmtMs(ex.latency_ms)}</Badge>
          {ex.ttft_ms != null && <Badge>TTFT {fmtMs(ex.ttft_ms)}</Badge>}
          {ex.chunk_count ? <Badge>Streamed · {ex.chunk_count} {ex.chunk_count === 1 ? 'Chunk' : 'Chunks'}</Badge> : <Badge>Not Streamed</Badge>}
        </div>
      )}
      {test.mcp && <McpInspectPanel mcp={test.mcp} />}
      {test.error && <ErrorBox error={test.error} />}
      {ex?.error_code === 'EMPTY_REPLY' ? (
        <div role="alert" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <span className="font-medium">Empty reply.</span> The system answered, but no reply text was found in its response. Check where the reply is read from (the reply path in the configuration) against the Raw Response below.
          {ex.error ? <span className="mt-1 block text-xs">{ex.error}</span> : null}
        </div>
      ) : (
        ex?.error && !test.error && <ErrorBox error={ex.error} />
      )}
      {ex && connectionAdvice(ex.outcome, ex.http_status) && <p className="text-xs text-muted">{connectionAdvice(ex.outcome, ex.http_status)}</p>}
      {/* Advice about the configuration waits until the system answers: beside a failure it is noise. */}
      {(test.error || ex?.error ? [] : (test.warnings ?? [])).map((w) => (
        <div key={w} className="flex gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
          {w}
        </div>
      ))}
      {ex?.output_text != null && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">Reply</div>
          <TextBlock text={ex.output_text} maxHeight={200} />
        </div>
      )}
      {ex?.meta && Object.keys(ex.meta).length > 0 && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">System Metadata</div>
          <KV data={ex.meta} />
        </div>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        {ex?.request != null && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Request Sent</div>
            <JsonViewer value={ex.request} maxHeight={220} />
          </div>
        )}
        {ex?.response_raw != null && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Raw Response</div>
            <JsonViewer value={ex.response_raw} maxHeight={220} />
          </div>
        )}
        {test.health && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Health Check</div>
            <JsonViewer value={test.health} maxHeight={180} />
          </div>
        )}
        {Object.keys(test.system_info ?? {}).length > 0 && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted">System Info (Saved With Each Run)</div>
            <JsonViewer value={test.system_info} maxHeight={180} />
          </div>
        )}
      </div>
    </div>
  )
}
