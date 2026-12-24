import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { secondsLeft, timeLeftText } from './eta'

const start = '2026-01-01T00:00:00Z'
const at = (s: number) => Date.parse(start) + s * 1000
const run = (over: Partial<Run> = {}) => ({ status: 'running', started_at: start, progress_done: 10, progress_total: 40, ...over }) as Run

describe('secondsLeft', () => {
  it('projects the average pace onto what is left', () => {
    expect(secondsLeft(run(), at(60))).toBe(180)
  })
  it('says nothing before there is a pace, or once nothing is left', () => {
    expect(secondsLeft(run({ progress_done: 4 }), at(60))).toBeNull()
    expect(secondsLeft(run(), at(10))).toBeNull()
    expect(secondsLeft(run({ progress_done: 40 }), at(60))).toBeNull()
    expect(secondsLeft(run({ status: 'queued' }), at(60))).toBeNull()
  })
})

describe('timeLeftText', () => {
  it('rounds to minutes and hours', () => {
    expect(timeLeftText(40)).toBe('under a minute left')
    expect(timeLeftText(230)).toBe('about 4 min left')
    expect(timeLeftText(230, true)).toBe('at most 4 min left')
    expect(timeLeftText(5400)).toBe('about 1 h 30 min left')
  })
})
