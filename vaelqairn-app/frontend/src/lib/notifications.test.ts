import { describe, expect, it } from 'vitest'
import type { AppNotification } from '../api/types'
import { arrived, notificationPath } from './notifications'

const note = (id: number, patch: Partial<AppNotification> = {}): AppNotification => ({ id, kind: 'run', tone: 'ok', title: 't', body: '', project_id: 'p', ref: 'r', read: false, created_at: '', ...patch })

describe('notifications', () => {
  it('leads to what it is about', () => {
    expect(notificationPath(note(1))).toBe('/projects/p/runs/r')
    expect(notificationPath(note(1, { kind: 'autopilot' }))).toBe('/projects/p/autopilot/r')
    expect(notificationPath(note(1, { kind: 'assessment', ref: null }))).toBe('/projects/p/runs')
    expect(notificationPath(note(1, { kind: 'benchmark', project_id: null, ref: null }))).toBe('/helper-models')
    expect(notificationPath(note(1, { ref: null }))).toBeNull()
  })

  it('announces only what came since, oldest first', () => {
    const list = [note(5), note(4), note(3, { read: true }), note(2)]
    expect(arrived(list, null)).toEqual([])
    expect(arrived(list, 2).map((n) => n.id)).toEqual([4, 5])
  })
})
