/** The bell in the sidebar: what finished, or needs the user, and the announcements as it happens. */
import * as RMenu from '@radix-ui/react-dropdown-menu'
import { useQueryClient } from '@tanstack/react-query'
import { Bell } from 'lucide-react'
import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { api } from '../api/client'
import { keys, useNotifications } from '../api/hooks'
import type { AppNotification, NotificationList } from '../api/types'
import { arrived, desktopOn, desktopSupported, notificationPath, setDesktop } from '../lib/notifications'
import { cn, errorMessage, fmtRelative } from '../lib/utils'
import { useFeedback } from './ui'

const DOT = { ok: 'bg-ok', warn: 'bg-warn', err: 'bg-err' }
const TONE_WORD = { ok: 'Finished', warn: 'Warning', err: 'Failed' }

/** Announces new ones: a toast here, a desktop notification while the page is not in view. */
function useAnnouncements(list: NotificationList | undefined, read: (ids?: number[]) => void) {
  const { toast } = useFeedback()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const seen = useRef<number | null>(null)
  const announce = useEffectEvent((n: AppNotification) => {
    const to = notificationPath(n)
    if (to === pathname && !document.hidden) {
      read([n.id]) // it is on screen already
      return
    }
    if (document.hidden && desktopOn()) {
      // The same tag in every open tab, so the browser shows it once.
      const shown = new Notification(n.title, { body: n.body, tag: `vaelqairn-${n.id}`, icon: '/favicon.svg' })
      shown.onclick = () => {
        window.focus()
        if (to) void navigate(to)
        read([n.id])
        shown.close()
      }
    }
    toast(
      <span className="flex flex-col gap-0.5">
        <span className="font-medium [overflow-wrap:anywhere]">{n.title}</span>
        {n.body && <span className="line-clamp-3 text-xs text-muted">{n.body}</span>}
        {to && (
          <Link to={to} onClick={() => read([n.id])} className="w-fit text-xs text-accent hover:underline">
            Open
          </Link>
        )}
      </span>,
      n.tone,
      8000,
    )
  })
  useEffect(() => {
    if (!list) return
    for (const n of arrived(list.items, seen.current).slice(-3)) announce(n)
    seen.current = Math.max(seen.current ?? 0, list.items[0]?.id ?? 0)
  }, [list])
}

export function NotificationBell() {
  const { data } = useNotifications()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useFeedback()
  const [desktop, setOn] = useState(desktopOn)
  /** Unread when the list was opened: marked while it is open. */
  const [fresh, setFresh] = useState<ReadonlySet<number>>(new Set())
  const show = (p: Promise<NotificationList>) => p.then((l) => void qc.setQueryData(keys.notifications, l))
  // Marking as read happens by itself: a failure there is not worth a toast.
  const read = (ids?: number[]) => void show(api.notifications.read(ids)).catch(() => undefined)
  const clear = () => void show(api.notifications.clear()).catch((e: unknown) => toast(`Could not clear the notifications: ${errorMessage(e)}`, 'err'))
  useAnnouncements(data, read)
  const items = data?.items ?? []
  const unread = data?.unread ?? 0

  const toggleDesktop = async () => {
    const on = await setDesktop(!desktop)
    setOn(on)
    if (!desktop && !on) toast('The browser does not allow notifications for this page. Allow them in its site settings.', 'warn')
  }

  return (
    <RMenu.Root
      onOpenChange={(open) => {
        if (!open) return
        setFresh(new Set(items.filter((n) => !n.read).map((n) => n.id)))
        if (unread) read()
      }}
    >
      <RMenu.Trigger asChild>
        <button
          type="button"
          title={unread ? `Notifications (${unread} new)` : 'Notifications'}
          className="relative flex h-8 items-center justify-center gap-2.5 rounded-md px-2.5 text-[13px] font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent lg:justify-start"
        >
          <Bell className="size-4 shrink-0" />
          <span className="sr-only lg:not-sr-only lg:flex-1 lg:text-left">Notifications</span>
          {unread > 0 && (
            <>
              <span className="hidden min-w-5 items-center justify-center rounded-full bg-accent px-1.5 text-[10.5px] leading-[18px] font-semibold text-accent-fg tabular lg:inline-flex" aria-hidden="true">
                {unread > 99 ? '99+' : unread}
              </span>
              <span className="absolute top-1 right-1.5 size-2 rounded-full bg-accent lg:hidden" aria-hidden="true" />
              <span className="sr-only">({unread} new)</span>
            </>
          )}
        </button>
      </RMenu.Trigger>
      <RMenu.Portal>
        <RMenu.Content side="right" align="start" sideOffset={6} className="z-50 flex max-h-[70vh] w-96 max-w-[calc(100vw-80px)] flex-col rounded-lg border border-line bg-surface shadow-xl">
          <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
            <span className="text-[13px] font-semibold">Notifications</span>
            {items.length > 0 && (
              <RMenu.Item onSelect={clear} className="cursor-pointer rounded px-1.5 py-0.5 text-xs text-muted outline-none data-[highlighted]:bg-surface-2 data-[highlighted]:text-fg">
                Clear All
              </RMenu.Item>
            )}
          </div>
          <div className="flex-1 overflow-y-auto p-1">
            {items.length === 0 && <p className="px-3 py-6 text-center text-[13px] text-muted">Nothing yet. Finished runs, assessments and Autopilot sessions appear here.</p>}
            {items.map((n) => {
              const to = notificationPath(n)
              return (
                <RMenu.Item key={n.id} onSelect={() => to && void navigate(to)} className={cn('flex gap-2.5 rounded-md px-3 py-2 outline-none data-[highlighted]:bg-surface-2', to && 'cursor-pointer')}>
                  <span className={cn('mt-1.5 size-2 shrink-0 rounded-full', DOT[n.tone])} aria-hidden="true" />
                  <span className="min-w-0 flex-1">
                    <span className={cn('block text-[13px] [overflow-wrap:anywhere]', fresh.has(n.id) && 'font-semibold')}>
                      {/* What the dot's colour and the bold title say, in words. */}
                      <span className="sr-only">{`${fresh.has(n.id) ? 'New, ' : ''}${TONE_WORD[n.tone]}: `}</span>
                      {n.title}
                    </span>
                    {n.body && <span className="line-clamp-2 text-xs text-muted">{n.body}</span>}
                    <span className="block text-[11px] text-faint">{fmtRelative(n.created_at)}</span>
                  </span>
                </RMenu.Item>
              )
            })}
          </div>
          {desktopSupported() && (
            <RMenu.CheckboxItem
              checked={desktop}
              onCheckedChange={() => void toggleDesktop()}
              onSelect={(e) => e.preventDefault()}
              className="flex cursor-pointer items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-[13px] outline-none data-[highlighted]:bg-surface-2"
            >
              <span>
                Desktop Notifications
                <span className="block text-xs text-muted">While Vaelqairn is open in a background tab</span>
              </span>
              <span className={cn('rounded-full px-2 py-0.5 text-[11px] font-medium', desktop ? 'bg-ok-soft text-ok' : 'bg-surface-2 text-muted')}>{desktop ? 'On' : 'Off'}</span>
            </RMenu.CheckboxItem>
          )}
        </RMenu.Content>
      </RMenu.Portal>
    </RMenu.Root>
  )
}
