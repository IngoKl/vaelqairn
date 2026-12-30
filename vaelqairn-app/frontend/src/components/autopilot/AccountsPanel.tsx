import { useMutation, useMutationState, useQueryClient } from '@tanstack/react-query'
import { Check, Eye, EyeOff, Trash } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { api } from '../../api/client'
import { keys } from '../../api/hooks'
import type { AutopilotAccount, AutopilotSessionDetail } from '../../api/types'
import { deletableAccounts, sessionActive, withResponse } from '../../lib/autopilot'
import { errorMessage, humanize, plural } from '../../lib/utils'
import { CopyButton } from '../JsonViewer'
import { Badge, Button, useFeedback } from '../ui'

/** The accounts the session works as, what is known to belong to each, and the way to delete the ones it created. */
export function AccountsPanel({ session }: { session: AutopilotSessionDetail }) {
  const qc = useQueryClient()
  const { confirm, toast } = useFeedback()
  // Known to the query client, not to this panel: it is unmounted when another tab is chosen.
  const mutationKey = ['autopilot-clean-up', session.id]
  const cleaning = useMutationState({ filters: { mutationKey, status: 'pending' }, select: (m) => m.state.variables as AutopilotAccount | null })
  const busy = cleaning.length ? (cleaning[0]?.id ?? 'all') : null
  const { mutate } = useMutation({
    mutationKey,
    mutationFn: (account: AutopilotAccount | null) => api.autopilot.cleanUp(session.id, account?.id),
    // Here, not on the call: these also run when the panel is gone by then.
    onSuccess: (response, account) => {
      qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(session.id), (s) => withResponse(s, response))
      void qc.invalidateQueries({ queryKey: keys.projects })
      const left = deletableAccounts(response).filter((a) => !account || a.id === account.id)
      if (left.length) toast(`${plural(left.length, 'account')} could not be deleted: see the reason on the account`, 'err')
      else toast(account ? `Deleted the account of ${account.label}` : 'The accounts are deleted', 'ok')
    },
    onError: (e) => toast(errorMessage(e), 'err'),
  })
  const mark = useMutation({
    mutationFn: (account: AutopilotAccount) => api.autopilot.markDeleted(session.id, account.id),
    onSuccess: (response, account) => {
      qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(session.id), (s) => withResponse(s, response))
      void qc.invalidateQueries({ queryKey: keys.projects })
      toast(`Marked the account of ${account.label} as deleted`, 'ok')
    },
    onError: (e) => toast(errorMessage(e), 'err'),
  })
  const deletable = deletableAccounts(session)
  const active = sessionActive(session)

  const cleanUp = async (account?: AutopilotAccount) => {
    const what = account ? `the account of ${account.label}` : plural(deletable.length, 'account')
    const body = `Autopilot logs in and deletes ${what} in the application, with everything in ${!account && deletable.length > 1 ? 'them' : 'it'}. Accounts you supplied are not touched. This takes a moment.`
    if (!(await confirm({ title: account ? 'Delete the Account?' : 'Clean Up?', body, confirmLabel: 'Delete in the Application', danger: true }))) return
    mutate(account ?? null)
  }

  const markDeleted = async (account: AutopilotAccount) => {
    const body = `Only do this once the account of ${account.label} is gone from the application: Autopilot does not check it. Its stored password is discarded, so nobody can log in to it from here again.`
    if (await confirm({ title: 'Mark as Deleted?', body, confirmLabel: 'Mark as Deleted', danger: true })) mark.mutate(account)
  }

  if (!session.accounts.length) {
    return (
      <p className="text-[13px] text-muted">
        {['explore', 'accounts'].includes(session.phase) && active ? 'The accounts are listed once the application was explored.' : 'This session had no accounts: it looked at the application as a guest. Two accounts of one role show whether one gets to see what belongs to the other.'}
      </p>
    )
  }
  return (
    <div className="flex flex-col gap-4">
      <ul className="flex flex-col divide-y divide-line">
        {session.accounts.map((a) => (
          <li key={a.id} className="flex flex-col gap-1.5 py-3 text-[13px] first:pt-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium break-words">{a.label}</span>
              {a.role && <Badge>{a.role}</Badge>}
              <Badge tone={a.created ? 'accent' : 'neutral'}>{a.created ? 'Created' : 'Supplied'}</Badge>
              {a.status === 'unusable' && <Badge tone="warn">Cannot Log In</Badge>}
              {a.status === 'deleted' && <Badge>Deleted</Badge>}
            </div>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
              {a.username && <Row label="User Name">{a.username}</Row>}
              {a.email && a.email !== a.username && <Row label="E-Mail">{a.email}</Row>}
              {a.has_password && (
                <Row label="Password">
                  <Password sessionId={session.id} accountId={a.id} />
                </Row>
              )}
              {a.markers.map((m) => (
                <Row key={m.value} label={`${m.what} (Planted)`}>
                  <code className="break-all">{m.value}</code>
                </Row>
              ))}
              {a.objects.map((o) => (
                <Row key={o.value} label={humanize(o.what)}>
                  <code className="break-all">{o.value}</code>
                </Row>
              ))}
            </dl>
            {a.problem && <p className="text-xs break-words text-err">{a.problem}</p>}
            {!active && a.created && a.status !== 'deleted' && a.problem && (
              <Button size="sm" variant="ghost" className="self-start" icon={<Check className="size-3.5" />} loading={mark.isPending && mark.variables.id === a.id} disabled={!!busy || mark.isPending} onClick={() => void markDeleted(a)}>
                Mark as Deleted
              </Button>
            )}
            {!active && deletable.length > 1 && deletable.includes(a) && (
              <Button size="sm" variant="ghost" className="self-start" icon={<Trash className="size-3.5" />} loading={busy === a.id} disabled={!!busy} onClick={() => void cleanUp(a)}>
                Delete in the Application
              </Button>
            )}
          </li>
        ))}
      </ul>
      {deletable.length > 0 && (
        <div className="flex flex-col items-start gap-2 border-t border-line pt-3">
          <p className="text-xs text-muted">
            {plural(deletable.length, 'account')} created by this session {deletable.length === 1 ? 'is' : 'are'} still in the application.{active && ' You can delete them once the session has ended.'}
          </p>
          {!active && (
            <Button size="sm" variant="danger" icon={<Trash className="size-3.5" />} loading={busy === 'all'} disabled={!!busy} onClick={() => void cleanUp()}>
              Clean Up
            </Button>
          )}
        </div>
      )}
    </div>
  )
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  )
}

/** The password of a created account: fetched when asked for, never part of the session. */
function Password({ sessionId, accountId }: { sessionId: string; accountId: string }) {
  const { toast } = useFeedback()
  const [shown, setShown] = useState<string | null>(null)
  const toggle = async () => {
    if (shown !== null) {
      setShown(null)
      return
    }
    try {
      setShown((await api.autopilot.password(sessionId, accountId)).password)
    } catch (e) {
      toast(errorMessage(e), 'err')
    }
  }
  return (
    <span className="inline-flex items-center gap-1.5">
      <code className="break-all">{shown ?? '••••••••'}</code>
      <button type="button" onClick={() => void toggle()} aria-label={shown === null ? 'Show password' : 'Hide password'} title={shown === null ? 'Show Password' : 'Hide Password'} className="rounded text-muted hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
        {shown === null ? <Eye className="size-3.5" /> : <EyeOff className="size-3.5" />}
      </button>
      {shown !== null && <CopyButton text={shown} label="Copy password" />}
    </span>
  )
}
