/** Notifications about finished work (``vaelqairn/notifications.py``). */
import type { AppNotification } from '../api/types'
import { projectPath, runDetailPath } from './paths'
import { STORAGE_KEYS } from './storageKeys'

/** Where a notification leads; null when what it is about is gone. */
export function notificationPath(n: Pick<AppNotification, 'kind' | 'project_id' | 'ref'>): string | null {
  if (n.kind === 'benchmark') return '/helper-models'
  if (!n.project_id) return null
  if (n.kind === 'assessment') return projectPath(n.project_id, 'runs')
  if (!n.ref) return null
  return n.kind === 'autopilot' ? projectPath(n.project_id, `autopilot/${encodeURIComponent(n.ref)}`) : runDetailPath({ id: n.ref, project_id: n.project_id })
}

/** The unread ones that came after ``seen`` (the newest id known), oldest first. The first list only sets the mark. */
export function arrived(items: AppNotification[], seen: number | null): AppNotification[] {
  return seen === null ? [] : items.filter((n) => n.id > seen && !n.read).reverse()
}

export const desktopSupported = () => typeof Notification !== 'undefined'

/** Switched on here and allowed by the browser. */
export function desktopOn(): boolean {
  try {
    return desktopSupported() && Notification.permission === 'granted' && localStorage.getItem(STORAGE_KEYS.desktopNotifications) === '1'
  } catch {
    return false
  }
}

/** Switch desktop notifications on (asking the browser for permission) or off; returns whether they are on now. */
export async function setDesktop(on: boolean): Promise<boolean> {
  if (on && desktopSupported() && Notification.permission !== 'granted') await Notification.requestPermission()
  try {
    localStorage.setItem(STORAGE_KEYS.desktopNotifications, on ? '1' : '0')
  } catch {
    /* storage unavailable */
  }
  return desktopOn()
}
