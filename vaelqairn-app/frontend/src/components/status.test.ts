import { describe, expect, it } from 'vitest'
import { RUN_STATUSES, runStatusLabel, stopCause } from './status'

describe('runStatusLabel', () => {
  it('uses the badge label, so the Runs filter and the status badge agree', () => {
    expect(runStatusLabel('completed')).toBe('Completed')
  })

  it('names both causes of a stopped run (safety cap, failure breaker)', () => {
    expect(runStatusLabel('stopped')).toBe('Stopped (Cap or Failures)')
  })

  it('shows an unknown status from a newer backend in Headline Case', () => {
    expect(runStatusLabel('waiting_for_slot')).toBe('Waiting for Slot')
  })

  it('lists every known status once', () => {
    expect(RUN_STATUSES).toEqual(['queued', 'running', 'completed', 'failed', 'cancelled', 'stopped', 'interrupted'])
  })
})

describe('stopCause', () => {
  it('tells the failure breaker from the safety cap by the error text', () => {
    expect(stopCause({ status: 'stopped', error: 'Stopped after 25 identical failures in a row (timeout)' })).toBe('breaker')
    expect(stopCause({ status: 'stopped', error: 'Request cap reached (2000 requests)' })).toBe('cap')
    expect(stopCause({ status: 'stopped', error: null })).toBe('cap')
  })

  it('is null for any other status', () => {
    expect(stopCause({ status: 'cancelled', error: 'Stopped after 3 identical failures' })).toBeNull()
  })
})

describe('stopCause at the token cap', () => {
  it('counts it as a cap', () => {
    expect(stopCause({ status: 'stopped', error: 'Token cap reached (500 tokens, sent and received; 620 used)' })).toBe('cap')
  })
})
