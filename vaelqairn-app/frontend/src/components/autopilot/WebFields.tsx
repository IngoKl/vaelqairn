import { useQuery } from '@tanstack/react-query'
import { Plus, Trash } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../api/client'
import { keys } from '../../api/hooks'
import type { AutopilotLogin, AutopilotWeb, Project } from '../../api/types'
import { scopeMode, withWindow, type SessionScope } from '../../lib/autopilot'
import { inWords } from '../../lib/scope'
import { EditProjectDialog } from '../projects'
import { ScopeFields } from '../scope'
import { Button, Checkbox, Field, Input, Segmented } from '../ui'

const NEW_LOGIN: AutopilotLogin = { label: '', role: '', username: '', password: '', by_hand: false }

/** Whether the session may sign up accounts, and what they are like. */
export function NewAccountsFields({ on, onToggle, value, onChange }: { on: boolean; onToggle: (on: boolean) => void; value: AutopilotWeb['new_accounts']; onChange: (v: AutopilotWeb['new_accounts']) => void }) {
  return (
    <div className="flex flex-col gap-3">
      <Checkbox
        checked={on}
        onChange={onToggle}
        label={
          <span>
            Create Test Accounts
            <span className="block text-xs text-muted">Sign up accounts under made-up names and put a recognizable value into each, to test whether one gets to see the other’s data. It stops where a payment, a CAPTCHA or a confirmation by e-mail or phone is needed. The accounts stay until you delete them.</span>
          </span>
        }
      />
      {on && (
        <div className="ml-6 grid gap-3 sm:grid-cols-3">
          <Field label="Accounts per Role" help="Your own logins of that role count.">
            <Input type="number" min={1} max={5} value={Number.isNaN(value.per_role) ? '' : value.per_role} onChange={(e) => onChange({ ...value, per_role: e.target.value.trim() ? Number(e.target.value) : Number.NaN })} />
          </Field>
          <Field label="Their Role" help="If one of your logins has the role of a new account, use its name.">
            <Input value={value.role} maxLength={60} onChange={(e) => onChange({ ...value, role: e.target.value })} placeholder="Customer" />
          </Field>
          <Field label="E-Mail Address" help="{user} becomes the user name.">
            <Input value={value.email} maxLength={200} onChange={(e) => onChange({ ...value, email: e.target.value })} />
          </Field>
        </div>
      )}
    </div>
  )
}

/** Where the session may go: all of the project's scope, one host, or hosts chosen for it. */
function ScopeChoice({ url, project, value, onChange }: { url: string; project: Project; value: SessionScope; onChange: (s: SessionScope) => void }) {
  const [editing, setEditing] = useState(false)
  const { hosts, excluded } = project.scope
  const mode = scopeMode(value, project.scope)
  const start = URL.canParse(url.trim()) ? new URL(url.trim()).host : 'the host of the address'
  const except = excluded.length ? ` Never: ${inWords(excluded)}.` : ''
  const edit = (
    <button type="button" className="text-accent hover:underline" onClick={() => setEditing(true)}>
      {hosts.length ? 'Edit Project Scope' : 'Set a Project Scope'}
    </button>
  )
  return (
    <div className="flex flex-col gap-2">
      <span className="text-xs font-medium">Scope</span>
      <Segmented
        label="Scope"
        value={mode}
        options={[
          { value: 'project', label: 'Project Scope', disabled: !hosts.length },
          { value: 'host', label: 'This Host Only' },
          { value: 'custom', label: 'Choose Hosts' },
        ]}
        onChange={(m) => onChange({ mode: m, rows: m === 'custom' && !value.rows.hosts.length ? { ...value.rows, hosts: [{ host: '', reach: 'host' }] } : value.rows })}
      />
      <p className="text-xs text-muted">
        {mode === 'project' && `${inWords(hosts)}.${except} Autopilot also opens the hosts no page links to. `}
        {mode === 'host' && `Only ${start}.${except} `}
        {mode === 'custom' && `Beside ${start}, ${hosts.length ? 'from the project’s scope' : 'for this session only'}.${except} `}
        {edit}
      </p>
      {mode === 'custom' && (
        <div className="rounded-md border border-line p-3">
          <ScopeFields value={value.rows} onChange={(rows) => onChange({ mode: 'custom', rows })} none={`Only ${start}.`} />
        </div>
      )}
      <p className="text-[11.5px] text-muted">Everything else is blocked, apart from a page’s own scripts, styles, fonts and images.</p>
      <EditProjectDialog project={project} open={editing} onOpenChange={setEditing} showScope />
    </div>
  )
}

/** The web application to explore: where it is, what else belongs to it, and the logins the session may use. */
export function WebFields({ value, onChange, project, scope, onScope }: { value: AutopilotWeb; onChange: (v: AutopilotWeb) => void; project: Project; scope: SessionScope; onScope: (s: SessionScope) => void }) {
  const { data: browser } = useQuery({ queryKey: keys.autopilotBrowser, queryFn: api.autopilot.browser, staleTime: 60_000 })
  const set = (patch: Partial<AutopilotWeb>) => onChange({ ...value, ...patch })
  const byHand = value.logins.some((x) => x.by_hand)
  const setLogin = (i: number, patch: Partial<AutopilotLogin>) => set({ logins: value.logins.with(i, { ...value.logins[i], ...patch }) })
  return (
    <div className="flex flex-col gap-4">
      {browser && !browser.available && (
        <p role="status" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          {browser.problem} Sessions on existing targets work without it.
        </p>
      )}
      <Field label="Address" help="Where the application starts. Autopilot only looks around at first: it changes nothing while it explores." required>
        <Input type="url" value={value.url} maxLength={2000} onChange={(e) => set({ url: e.target.value })} placeholder="https://app.example.com/" />
      </Field>
      <ScopeChoice url={value.url} project={project} value={scope} onChange={onScope} />
      <Field label="Login Page (Optional)" help="Only needed when no link leads to it.">
        <Input value={value.login_url} maxLength={2000} onChange={(e) => set({ login_url: e.target.value })} placeholder="/login" />
      </Field>

      <fieldset className="flex flex-col gap-2.5">
        <legend className="mb-1.5 text-xs font-medium">Logins (Optional)</legend>
        {value.logins.map((x, i) => (
          <div key={i} className="flex flex-col gap-2 rounded-md border border-line p-3">
            <div className="grid items-start gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
              <Field label="Name">
                <Input value={x.label} maxLength={60} onChange={(e) => setLogin(i, { label: e.target.value })} placeholder="Anna" />
              </Field>
              <Field label="Role">
                <Input value={x.role} maxLength={60} onChange={(e) => setLogin(i, { role: e.target.value })} placeholder="Customer" />
              </Field>
              {!x.by_hand && (
                <>
                  <Field label="User Name">
                    <Input value={x.username} maxLength={300} autoComplete="off" onChange={(e) => setLogin(i, { username: e.target.value })} />
                  </Field>
                  <Field label="Password">
                    <Input type="password" value={x.password} maxLength={1000} autoComplete="new-password" onChange={(e) => setLogin(i, { password: e.target.value })} />
                  </Field>
                </>
              )}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Checkbox checked={x.by_hand} onChange={(by_hand) => setLogin(i, { by_hand })} label="I Log In Myself (Single Sign-On, Second Factor)" />
              <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} onClick={() => set({ logins: value.logins.toSpliced(i, 1) })}>
                Remove
              </Button>
            </div>
          </div>
        ))}
        <Button size="sm" className="self-start" icon={<Plus className="size-3.5" />} disabled={value.logins.length >= 10} onClick={() => set({ logins: [...value.logins, NEW_LOGIN] })}>
          Add Login
        </Button>
        <p className="text-[11.5px] text-muted">
          Two accounts of one role show whether one can see the other’s data; accounts of different roles become targets of their own. Passwords stay in memory, are typed only into pages in scope and never reach the planner. <code>{'${ENV:NAME}'}</code> works, too.
        </p>
      </fieldset>

      <div className="flex flex-col gap-2.5">
        <Checkbox checked={value.as_guest || value.logins.length === 0} disabled={value.logins.length === 0} onChange={(as_guest) => set({ as_guest })} label="Also Look Around Without a Login" />
        <Checkbox
          checked={withWindow(value).show_browser}
          disabled={byHand}
          onChange={(show_browser) => set({ show_browser })}
          label={
            <span>
              Show the Browser Window
              {byHand && <span className="block text-xs text-muted">Needed while you log in yourself.</span>}
            </span>
          }
        />
        <Checkbox checked={!value.verify_tls} onChange={(ignore) => set({ verify_tls: !ignore })} label="Accept Certificates That Cannot Be Checked" />
      </div>
    </div>
  )
}
