/** The users a surface can log in as, side by side in the target editor: the main account and a second one. */
import { Plus, Trash } from 'lucide-react'
import type { ReactNode } from 'react'
import type { ConnectorInfo, SecondAccount } from '../../api/types'
import { loginFields, loginSchema } from '../../lib/targetUsers'
import { SchemaForm } from '../SchemaForm'
import { Button, Card, Field, Input } from '../ui'

function UserPanel({ title, help, action, children }: { title: string; help: string; action?: ReactNode; children?: ReactNode }) {
  return (
    <section aria-label={title} className="flex flex-col gap-3 rounded-md border border-line p-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h4 className="text-[13px] font-medium">{title}</h4>
          <p className="text-xs text-muted">{help}</p>
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

export function UsersCard({
  connector,
  config,
  second,
  unused,
  mainApart = true,
  onConfig,
  onSecond,
}: {
  connector: ConnectorInfo
  /** The surface's configuration, which holds the main account's login. */
  config: Record<string, unknown>
  second: SecondAccount | null
  /** The surface is not one that modules chat with, so nothing logs in as the second account. */
  unused?: boolean
  /** Show the main account here; otherwise its login (a model's API key) is in the configuration. */
  mainApart?: boolean
  onConfig: (config: Record<string, unknown>) => void
  onSecond: (second: SecondAccount | null) => void
}) {
  const fields = loginFields(connector, config, second)
  return (
    <Card title="Users" subtitle={mainApart ? 'Who Vaelqairn logs in as. Everything else in the configuration is the same for every user.' : 'Vaelqairn uses the API key in the configuration. A second account is only for tests between users.'} bodyClassName="flex flex-col gap-3 p-4">
      {mainApart && (
        <UserPanel title="Main Account" help="Chats and tests ask as this user.">
          <SchemaForm schema={loginSchema(connector.config_schema, fields)} value={config} onChange={onConfig} />
        </UserPanel>
      )}
      <UserPanel
        title="Second Account (Optional)"
        help={
          unused
            ? 'Not used: only modules that chat log in as a second account, and this surface is not a chat system.'
            : 'Another user of the same system, for the tests between users: they plant or own something as one user and ask for it as the other.'
        }
        action={
          second ? (
            <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} aria-label="Remove second account" onClick={() => onSecond(null)}>
              Remove
            </Button>
          ) : (
            <Button size="sm" className="shrink-0" icon={<Plus className="size-3.5" />} onClick={() => onSecond({ label: 'Second Account', config: {} })}>
              Add Second Account
            </Button>
          )
        }
      >
        {second && (
          <>
            <SchemaForm schema={loginSchema(connector.config_schema, fields, true)} value={second.config} onChange={(c) => onSecond({ ...second, config: c })} />
            <Field label="Label" help="How this user appears in results and reports, e.g. their name or role.">
              <Input value={second.label} onChange={(e) => onSecond({ ...second, label: e.target.value })} placeholder="Second Account" />
            </Field>
          </>
        )}
      </UserPanel>
      {connector.credential_fields.includes('auth_username') && (
        <p className="text-xs text-muted">
          How a login is sent (Auth Type, setup requests) is in the configuration. A setup request that logs in takes <code className="font-mono">{'{{auth_username}}'}</code> and <code className="font-mono">{'{{auth_password}}'}</code> from the user here.
        </p>
      )}
    </Card>
  )
}
