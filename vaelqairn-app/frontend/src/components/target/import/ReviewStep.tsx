import { KeyRound } from 'lucide-react'
import { useState } from 'react'
import type { FoundHeader, FoundRequest, TargetDraft } from '../../../api/targetImport'
import { requestCount } from '../../../lib/har'
import { mapNames, str } from '../../../lib/targetConfig'
import { cn } from '../../../lib/utils'
import { Badge, Button, Card, Checkbox, Spinner, Th } from '../../ui'
import { HowItWorks } from '../Outline'
import { CONNECTOR_LABEL, ID_FORMAT_LABEL, SecretNames, Warnings } from './shared'
import { MODE_LABEL, WsFrameCard } from './websocket'

export function ReviewStep({
  result,
  config,
  connectorType,
  busy,
  onPick,
  onToggle,
  ws,
}: {
  result: TargetDraft
  config: Record<string, unknown>
  connectorType: string
  busy: boolean
  onPick: (index: number) => void
  onToggle: (h: FoundHeader, on: boolean) => void
  ws: { frame: string; onFrame: (v: string) => void; onApply: () => void }
}) {
  const isWs = connectorType === 'ws_chat'
  const selected = result.requests.find((r) => r.index === result.selected) ?? null
  return (
    <div className="flex flex-col gap-4">
      {result.requests.length > 1 && <RequestList requests={result.requests} selected={result.selected} recording={result.recording} omitted={result.omitted} busy={busy} onPick={onPick} />}
      {result.warnings.length > 0 && <Warnings items={result.warnings} />}
      {selected && result.draft && (
        <>
          <Card title="What Was Found" bodyClassName="p-4">
            <div className="flex flex-col gap-2 text-[13px]">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                <dt className="text-muted">Connector</dt>
                <dd>{CONNECTOR_LABEL[connectorType] ?? connectorType}</dd>
                <dt className="text-muted">Message Field</dt>
                <dd>
                  {result.analysis.message_field && (!isWs || result.analysis.frame_given) ? <code className="font-mono">{result.analysis.message_field}</code> : <span className="text-warn">{isWs ? 'No example frame yet' : 'Not found'}</span>}
                  {result.analysis.message_value ? <span className="text-muted"> · {result.recording ? 'recorded' : 'copied'} value “{result.analysis.message_value.slice(0, 80)}”</span> : null}
                </dd>
                {isWs && Array.isArray(config.subprotocols) && config.subprotocols.length > 0 && (
                  <>
                    <dt className="text-muted">Subprotocols</dt>
                    <dd className="font-mono">{(config.subprotocols as string[]).join(', ')}</dd>
                  </>
                )}
                {(connectorType === 'http_chat' || isWs) && (
                  <>
                    <dt className="text-muted">Conversation ID</dt>
                    <dd>
                      {result.analysis.conversation_field ? <code className="font-mono">{result.analysis.conversation_field}</code> : <span className="text-muted">None in the request</span>}
                      <span className="text-muted">
                        {' '}
                        · {MODE_LABEL[str(config, 'conversation_mode')] ?? str(config, 'conversation_mode')}
                        {str(config, 'conversation_mode') === 'client_id' && ` (${ID_FORMAT_LABEL[str(config, 'client_id_format')] ?? str(config, 'client_id_format')})`}
                      </span>
                    </dd>
                    <SecretNames label="Cookies" names={mapNames(config, 'cookies')} note="secret; renewed when the server sets new ones, per conversation" />
                    <SecretNames label="Secret Headers" names={mapNames(config, 'secret_headers')} note="secret" />
                    {str(config, 'history_system') && (
                      <>
                        <dt className="text-muted">System Message</dt>
                        <dd className="min-w-0 truncate" title={str(config, 'history_system')}>
                          “{str(config, 'history_system').slice(0, 120)}” <span className="text-muted">· sent first in {'{{history}}'}</span>
                        </dd>
                      </>
                    )}
                  </>
                )}
                {['openai_chat', 'openai_responses', 'anthropic'].includes(connectorType) && (
                  <>
                    <dt className="text-muted">Model</dt>
                    <dd className="font-mono">{str(config, 'model') || '—'}</dd>
                    <dt className="text-muted">Stream</dt>
                    <dd>{config.stream ? 'Yes' : 'No'}</dd>
                  </>
                )}
                <dt className="text-muted">TLS Verification</dt>
                <dd>{config.verify_tls === false ? <span className="text-warn">Off (--insecure)</span> : 'On'}</dd>
              </dl>
            </div>
          </Card>
          <HowItWorks connectorType={connectorType} config={config} title="How the Target Will Work" facts />
          {isWs && <WsFrameCard config={config} frame={ws.frame} onFrame={ws.onFrame} onApply={ws.onApply} busy={busy} />}
          <HeaderTable headers={result.headers} busy={busy} onToggle={onToggle} />
        </>
      )}
    </div>
  )
}

/** ``omitted``: how many static files a recording holds besides. */
function RequestList({ requests, selected, recording, omitted, busy, onPick }: { requests: FoundRequest[]; selected: number | null; recording: boolean; omitted: number; busy: boolean; onPick: (index: number) => void }) {
  const [all, setAll] = useState(false)
  // A recording holds everything the page did, so the list starts with what may be the chat.
  const likely = requests.filter((r) => r.chat_like || r.index === selected)
  const shown = recording && !all && likely.length ? likely : requests
  const others = requests.length - likely.length
  return (
    <Card
      title={recording ? 'Requests in the File' : 'Requests in the Paste'}
      subtitle={`The most chat-like request is selected. ${recording ? 'Pick another one to import that instead.' : 'Skipped requests are grayed out; pick one to import it anyway.'}${omitted ? ` Not listed: ${requestCount(omitted)} for images, scripts and the like.` : ''}`}
      actions={
        recording && likely.length > 0 && others > 0 ? (
          <Button size="sm" variant="ghost" onClick={() => setAll(!all)}>
            {all ? 'Show Chat Requests Only' : `Show ${others} Other Request${others === 1 ? '' : 's'}`}
          </Button>
        ) : undefined
      }
      bodyClassName="p-0"
    >
      <ul className="max-h-56 divide-y divide-line overflow-y-auto">
        {shown.map((r) => {
          const active = r.index === selected
          return (
            <li key={r.index}>
              <button
                type="button"
                disabled={busy}
                onClick={() => onPick(r.index)}
                className={cn('flex w-full items-center gap-2 px-4 py-2 text-left text-xs hover:bg-surface-2', active && 'bg-accent-soft', !r.chat_like && !active && 'text-faint')}
                aria-pressed={active}
              >
                <span className="w-5 shrink-0 text-faint tabular">{r.index + 1}</span>
                <Badge tone={r.chat_like ? 'accent' : 'neutral'}>{r.method}</Badge>
                <span className="min-w-0 flex-1 truncate font-mono" title={r.url}>
                  {r.url || '—'}
                </span>
                {recording && r.message_value && <span className="max-w-[35%] shrink-0 truncate text-muted">“{r.message_value}”</span>}
                {r.skip_reason ? <span className="shrink-0 italic">{r.skip_reason}</span> : <Badge tone="ok">Chat Request</Badge>}
              </button>
            </li>
          )
        })}
      </ul>
    </Card>
  )
}

function HeaderTable({ headers, busy, onToggle }: { headers: FoundHeader[]; busy: boolean; onToggle: (h: FoundHeader, on: boolean) => void }) {
  if (!headers.length) return null
  return (
    <Card title="Headers" subtitle="Browser-only headers are dropped by default. Credentials go into the connector's secret fields and are masked." bodyClassName="p-0" actions={busy ? <Spinner /> : undefined}>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
            <tr>
              <Th className="w-14">Keep</Th>
              <Th>Header</Th>
              <Th>Value</Th>
              <Th>Why</Th>
            </tr>
          </thead>
          <tbody>
            {headers.map((h) => (
              <tr key={h.name} className={cn('border-t border-line align-top', !h.keep && 'text-faint')}>
                <td className="px-3 py-2">
                  <Checkbox checked={h.keep} disabled={busy} onChange={(on) => onToggle(h, on)} ariaLabel={`Keep ${h.name}`} />
                </td>
                <td className="px-3 py-2 font-mono whitespace-nowrap">
                  {h.name}
                  {h.secret && (
                    <Badge tone="warn" className="ml-1.5" title="Stored in a secret field and masked">
                      <KeyRound className="size-3" /> Secret
                    </Badge>
                  )}
                </td>
                <td className="max-w-[260px] px-3 py-2">
                  <div className="truncate font-mono" title={h.secret ? undefined : h.value_preview}>
                    {h.value_preview}
                  </div>
                  {h.keep && h.stored_as && h.stored_as !== 'Header' && <div className="mt-0.5 text-[11px] text-muted">{h.stored_as}</div>}
                </td>
                <td className="px-3 py-2 text-muted">{h.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}
