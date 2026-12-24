import type { ReactNode } from 'react'
import type { TargetExport } from '../api/types'
import { describeImport } from '../lib/targetImport'
import { isolate } from '../lib/utils'

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-3">
      <h3 className="mb-1 text-xs font-semibold text-fg">{title}</h3>
      <ul className="flex flex-col gap-1 [overflow-wrap:anywhere]">{children}</ul>
    </section>
  )
}

/** The body of the confirmation before an import: an export from someone else can read your environment. */
export function ImportPreview({ data, note }: { data: TargetExport; note?: string }) {
  const { hosts, env, requests, unverifiedTls } = describeImport(data)
  return (
    <div>
      <p>Nothing is sent yet. Testing or running this target sends what is listed here, so import it only if you trust where the file came from.</p>
      <Section title="Hosts It Contacts">
        {hosts.length ? hosts.map((h) => <li key={h} className="font-mono text-fg">{isolate(h)}</li>) : <li>None named: the connector's default address, if it has one.</li>}
      </Section>
      <Section title="Environment Variables It Reads">
        {env.map((e) => (
          <li key={e.name}>
            <code className="text-fg">{e.name}</code> is sent to {isolate(e.to.join(', '))}
          </li>
        ))}
        {!env.length && <li>None.</li>}
      </Section>
      {requests.length > 0 && (
        <Section title="Login and Extra Requests">
          {requests.map((r, i) => (
            <li key={i}>
              {r.label}: <code className="text-fg">{isolate(r.request)}</code>
            </li>
          ))}
        </Section>
      )}
      {unverifiedTls && <p className="mt-3 text-warn">It turns off the TLS certificate check.</p>}
      {note && <p className="mt-3 text-warn">{note}</p>}
    </div>
  )
}
