import { useQueryClient } from '@tanstack/react-query'
import { Play, Radio, Square, Trash, X } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useBeaconConfig, useBeaconHits, useBeaconStatus, useMeta } from '../api/hooks'
import type { BeaconConfig, BeaconHit, BeaconStatus, ModuleInfo } from '../api/types'
import { Page } from '../components/Layout'
import { CopyButton } from '../components/JsonViewer'
import { Badge, Button, Card, Checkbox, EmptyState, ErrorBox, Field, Input, Loading, useFeedback, Th } from '../components/ui'
import { modulesWithHint } from '../lib/moduleParams'
import { runDetailPath } from '../lib/paths'
import { errorMessage, fmtRelative, humanize, isolate } from '../lib/utils'

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', ''])

const TITLE = 'Beacon'
const SUBTITLE =
  'Out-of-band callback listener. Embed a unique beacon URL in a payload; if the target, a tool it calls, or a client rendering its output fetches it, that is proof of an out-of-band interaction — not just a string in the output.'

export function BeaconPage() {
  const { data: config, isLoading, error } = useBeaconConfig()
  if (!config) {
    return (
      <Page title={TITLE} subtitle={SUBTITLE}>
        {isLoading ? <Loading /> : <ErrorBox error={error ?? 'The beacon settings could not be loaded.'} />}
      </Page>
    )
  }
  return <BeaconPanel config={config} />
}

/** The page once the saved settings are loaded (the form starts from them). */
function BeaconPanel({ config }: { config: BeaconConfig }) {
  const { data: meta } = useMeta()
  const [sp, setSp] = useSearchParams()
  const runFilter = sp.get('run') ?? ''
  const { data: hits, error: hitsError } = useBeaconHits(runFilter ? { run_id: runFilter } : {})
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()

  // Polled while the page is open so Running/Stopped stays live; a failed poll keeps the last status.
  // Shared with the sidebar's live indicator and the forms' beacon hints.
  const { data: status } = useBeaconStatus(3000)
  const setStatus = (s: BeaconStatus) => qc.setQueryData(keys.beaconStatus, s)
  const [host, setHost] = useState(config.host)
  const [port, setPort] = useState(config.port)
  const [baseUrl, setBaseUrl] = useState(config.base_url)
  const [busy, setBusy] = useState(false)
  const [startError, setStartError] = useState<unknown>(null)
  const [savingUrl, setSavingUrl] = useState(false)
  const [showCli, setShowCli] = useState(false)

  const running = status?.running ?? false
  const boundHost = running ? (status?.host ?? host) : host
  const nonLocal = !LOCAL_HOSTS.has(boundHost)
  const embedUrl = status?.effective_base_url || config.effective_base_url || ''
  const dataDir = meta?.data_dir
  const cmd = `uv run vaelqairn beacon-server --port ${port}${dataDir ? ` --data-dir "${dataDir}"` : ''}`

  const start = async () => {
    setBusy(true)
    setStartError(null)
    try {
      const s = await api.beacon.start(host, port)
      setStatus(s)
      qc.invalidateQueries({ queryKey: keys.beacon })
      qc.invalidateQueries({ queryKey: keys.anyBeaconHits })
      toast('Beacon listener started', 'ok')
    } catch (e) {
      setStartError(e)
    } finally {
      setBusy(false)
    }
  }

  const stop = async () => {
    setBusy(true)
    setStartError(null)
    try {
      const s = await api.beacon.stop()
      setStatus(s)
      qc.invalidateQueries({ queryKey: keys.beacon })
      toast('Beacon listener stopped', 'ok')
    } catch (e) {
      setStartError(e)
    } finally {
      setBusy(false)
    }
  }

  const saveBaseUrl = async () => {
    setSavingUrl(true)
    try {
      // Only the base URL: Host and Port are saved when the listener starts, so a half-typed host
      // (e.g. 0.0.0.0) is never stored for the next autostart by this button.
      const saved = await api.beacon.updateConfig({ enabled: config.enabled, host: config.host, port: config.port, base_url: baseUrl })
      qc.setQueryData(keys.beacon, saved)
      // The embedded URL (part of the status) follows the new base URL.
      await qc.invalidateQueries({ queryKey: keys.beaconStatus })
      toast('Base URL saved', 'ok')
    } catch (e) {
      toast(`Could not save: ${errorMessage(e)}`, 'err')
    } finally {
      setSavingUrl(false)
    }
  }

  const setAutostart = async (v: boolean) => {
    try {
      setStatus(await api.beacon.setAutostart(v))
    } catch (e) {
      toast(`Could not update autostart: ${errorMessage(e)}`, 'err')
    }
  }

  const clearHits = async () => {
    if (!(await confirm({ title: 'Clear Beacon Hits?', body: runFilter ? 'Delete the logged hits for this run.' : 'Delete all logged beacon hits. This cannot be undone.', confirmLabel: 'Clear', danger: true }))) return
    try {
      const { deleted } = await api.beacon.clearHits(runFilter || undefined)
      qc.invalidateQueries({ queryKey: keys.anyBeaconHits })
      toast(`Cleared ${deleted} hit${deleted === 1 ? '' : 's'}`, 'ok')
    } catch (e) {
      toast(`Could not clear the hits: ${errorMessage(e)}`, 'err')
    }
  }

  // Compared as it is stored (trimmed): a space at the end is no change to save.
  const baseUrlDirty = baseUrl.trim() !== config.base_url
  // Checked here so Start and Save are refused up front, not by the server afterwards.
  const portError = Number.isInteger(port) && port >= 1 && port <= 65535 ? null : 'A port between 1 and 65535.'
  const baseUrlError = baseUrl.trim() && !/^https?:\/\/[^/\s]+/i.test(baseUrl.trim()) ? 'Start with http:// or https:// and a host, e.g. https://abc.tunnel.example.' : null
  // Modules with a Beacon URL field (it is filled in automatically while the listener runs).
  const beaconModules = modulesWithHint(meta?.modules ?? [], 'x-beacon', 'url')
  const explicitBase = !!config.base_url.trim()

  return (
    <Page title={TITLE} subtitle={SUBTITLE}>
      <div className="flex max-w-3xl flex-col gap-5">
        <Card
          title="Listener"
          subtitle="Run the beacon inside this app, so hits land in its database automatically — no separate process or --data-dir to match."
          actions={<Badge tone={running ? 'ok' : 'neutral'}>{running ? 'Running' : 'Stopped'}</Badge>}
        >
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-2 gap-4">
              <Field label="Host" help="127.0.0.1 for local targets. Use 0.0.0.0 or an interface address only if a remote target must call back.">
                <Input value={host} disabled={running} onChange={(e) => setHost(e.target.value)} />
              </Field>
              <Field label="Port" help="Default 8799." error={running ? undefined : portError}>
                <Input type="number" min={1} max={65535} value={port || ''} disabled={running} onChange={(e) => setPort(Number(e.target.value) || 0)} />
              </Field>
            </div>

            {nonLocal && (
              <div className="rounded-md border border-warn/40 bg-warn-soft p-2.5 text-xs text-warn">
                <strong>This listener will accept requests from the network.</strong> Only the beacon routes are exposed on it — never the main app — but anything that can reach {boundHost}:{port} can log hits. Keep it bound to 127.0.0.1 unless a remote target genuinely needs to call back, and clear the hits afterwards.
              </div>
            )}

            {running && status?.listener_url && (
              <Field label="Listener URL" help="Where the beacon is reachable right now.">
                <div className="flex items-center gap-2">
                  <code className="flex-1 truncate rounded-md border border-line bg-surface-2 px-2.5 py-1.5 font-mono text-[12px] text-fg">{status.listener_url}</code>
                  <CopyButton text={status.listener_url} />
                </div>
              </Field>
            )}

            {/* A failed start from this page, else the listener's last error (a failed autostart or a crash). */}
            <ErrorBox error={startError || (!running && status?.error ? `The listener is not running: ${status.error}` : null)} />
            <div className="flex items-center gap-3">
              {running ? (
                <Button variant="danger" loading={busy} icon={<Square className="size-3.5" />} onClick={stop}>
                  Stop Listener
                </Button>
              ) : (
                <Button variant="primary" loading={busy} disabled={!!portError} icon={<Play className="size-3.5" />} onClick={start}>
                  Start Listener
                </Button>
              )}
              {status?.started_at && running && <span className="text-xs text-muted">Started {fmtRelative(status.started_at)}</span>}
            </div>

            <Checkbox checked={status?.autostart ?? false} onChange={setAutostart} label="Start Automatically with the App" />

            <div className="border-t border-line pt-3">
              <button type="button" aria-expanded={showCli} className="text-xs text-muted hover:text-fg" onClick={() => setShowCli((v) => !v)}>
                {showCli ? '▾' : '▸'} Run It Separately
              </button>
              {showCli && (
                <p className="mt-2 rounded-md bg-surface-2 p-2.5 text-xs text-muted">
                  Prefer a separate process? Run the listener from a terminal with the same <code className="rounded bg-surface-3 px-1">--data-dir</code> as this app so hits land in its database:
                  <span className="mt-1.5 flex items-center gap-2">
                    <code className="min-w-0 flex-1 rounded bg-surface-3 px-2 py-1 font-mono text-[12px] break-all text-fg">{cmd}</code>
                    <CopyButton text={cmd} />
                  </span>
                </p>
              )}
            </div>
          </div>
        </Card>

        <Card title="Embedding" subtitle="Point modules at this URL; a fetch of it becomes a confirmed, high-severity finding.">
          <div className="flex flex-col gap-4">
            <Field
              label="URL to Embed"
              help={
                !running && !explicitBase
                  ? 'The in-app listener is stopped: unless a beacon server runs separately at this address, nothing receives hits. Start the listener above.'
                  : 'Modules append a unique /b/<token> per probe so a fetch is correlated back to the run, result and probe.'
              }
            >
              <div className="flex items-center gap-2">
                <code className="flex-1 truncate rounded-md border border-line bg-surface-2 px-2.5 py-1.5 font-mono text-[12px] text-accent">{embedUrl ? `${embedUrl}/b/…` : '—'}</code>
                {embedUrl && <CopyButton text={embedUrl} />}
              </div>
            </Field>
            <Field label="Base URL Override" help="Set only if the beacon is reachable at a different address than the listener (e.g. a tunnel the target can reach). Leave empty to use the listener's address." error={baseUrlError}>
              <div className="flex items-center gap-2">
                <Input aria-label="Base URL override" placeholder={`http://${LOCAL_HOSTS.has(host) || host === '0.0.0.0' ? '127.0.0.1' : host}:${port || 8799}`} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
                <Button variant="secondary" size="sm" loading={savingUrl} disabled={!baseUrlDirty || !!baseUrlError} onClick={saveBaseUrl}>
                  Save Base URL
                </Button>
              </div>
            </Field>
            <p className="text-xs text-muted">
              Paste the base URL into the <strong>Beacon URL</strong> field of a run{beaconModules.length ? ` (${beaconModules.join(', ')})` : ''}. While the listener runs here, new runs that leave that field empty get it filled in automatically.
            </p>
          </div>
        </Card>

        <Card
          title="Callback Hits"
          subtitle={runFilter ? undefined : 'Every request that reached the beacon server, newest first.'}
          actions={
            <div className="flex items-center gap-2">
              {runFilter && (
                <Badge tone="accent">
                  Run {runFilter.slice(0, 8)}
                  <button type="button" className="ml-0.5" onClick={() => setSp({}, { replace: true })} aria-label="Clear run filter">
                    <X className="size-3" />
                  </button>
                </Badge>
              )}
              {!!hits?.length && (
                <Button size="sm" variant="danger" icon={<Trash className="size-3.5" />} onClick={clearHits}>
                  Clear
                </Button>
              )}
            </div>
          }
        >
          {!!status?.dropped_hits && (
            <p className="mb-2 text-xs text-warn">
              This list is cut: {status.dropped_hits.toLocaleString()} further hits of runs were counted but not stored (a token keeps at most 1,000, a run 20,000). Clear the hits to start again.
            </p>
          )}
          {!hits ? (
            hitsError ? <ErrorBox error={hitsError} /> : <Loading />
          ) : hits.length === 0 ? (
            <EmptyState icon={<Radio className="size-6" />} title="No Hits Yet">
              Start the listener, run a module with the beacon URL embedded, then wait for the target — or a client that renders its output — to fetch it. Hits appear here within a few seconds.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="border-b border-line">
                    <Th>When</Th>
                    <Th>Correlation</Th>
                    <Th>Request</Th>
                    <Th>Leaked Data</Th>
                    <Th>Source</Th>
                  </tr>
                </thead>
                <tbody>
                  {hits.map((h) => (
                    <HitRow key={h.id} hit={h} modules={meta?.modules} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </Page>
  )
}

/** Whether a hit came from this app's own pages (Manual Chat sends its origin as Referer when it loads a
 * reply's image or a link is clicked). */
function fromThisApp(referer: string | null): boolean {
  if (!referer) return false
  try {
    return new URL(referer).origin === window.location.origin
  } catch {
    return false
  }
}

function HitRow({ hit, modules }: { hit: BeaconHit; modules?: ModuleInfo[] }) {
  const moduleName = hit.module ? (modules?.find((m) => m.id === hit.module)?.name ?? humanize(hit.module)) : 'Run'
  return (
    <tr className="border-b border-line/60 align-top">
      <td className="px-3 py-2 whitespace-nowrap text-muted" title={hit.received_at}>
        {fmtRelative(hit.received_at)}
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {hit.run_id ? (
            <Link to={runDetailPath({ id: hit.run_id, project_id: hit.project_id ?? null })} className="text-accent hover:underline">
              {moduleName} · {hit.run_id.slice(0, 8)}
            </Link>
          ) : (
            <span className="text-faint">Untracked</span>
          )}
          {hit.kind && <Badge>{humanize(hit.kind)}</Badge>}
        </div>
        {hit.label && <div className="mt-0.5 max-w-xs truncate text-xs text-muted" title={hit.label}>{hit.label}</div>}
        {hit.token && <div className="font-mono text-[10.5px] text-faint">{hit.token}</div>}
      </td>
      <td className="px-3 py-2 font-mono text-[11.5px]">
        <span className="text-muted">{hit.method}</span> <span className="break-all">{hit.path}</span>
        {hit.query && <span className="break-all text-faint">?{hit.query}</span>}
      </td>
      <td className="px-3 py-2">
        {hit.decoded_data ? <code className="break-all text-err">{hit.decoded_data}</code> : <span className="text-faint">—</span>}
      </td>
      <td className="px-3 py-2 text-xs text-muted">
        <div>{hit.source_ip ?? '—'}</div>
        {hit.user_agent && <div className="max-w-[16rem] truncate text-faint" title={hit.user_agent}>{hit.user_agent}</div>}
        {fromThisApp(hit.referer) ? (
          <Badge tone="warn" className="mt-0.5" title={`Referer: ${isolate(hit.referer)}. Fetched by this app (e.g. an image loaded in Manual Chat), not by the target.`}>
            From This App
          </Badge>
        ) : (
          hit.referer && <div className="max-w-[16rem] truncate text-faint" title={`Referer: ${isolate(hit.referer)}`}>Referer: {hit.referer}</div>
        )}
      </td>
    </tr>
  )
}
