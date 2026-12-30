import { describe, expect, it } from 'vitest'
import { originalText, parseTimes, replayBlock, replayOf, requestsText, sentAgainText, verdictText } from './replay'

describe('replay', () => {
  it('reads what a run was made from', () => {
    expect(replayOf({ params: {} })).toBeNull()
    expect(replayOf({ params: { replay_of: { run_id: 'a', result_id: 1, edited: false, turns: [] } } })?.result_id).toBe(1)
    expect(replayBlock({})).toBeNull()
    expect(replayBlock({ replay: { tries: [] } })).not.toBeNull()
  })

  it('accepts 1 to 100 tries', () => {
    expect(parseTimes(' 10 ')).toBe(10)
    expect(parseTimes('100')).toBe(100)
    for (const bad of ['', '0', '101', '2.5', '-1', '1e2', 'ten']) expect(parseTimes(bad)).toBeNull()
  })

  it('counts requests per turn', () => {
    expect(requestsText(1, 1)).toBe('1 request to the target')
    expect(requestsText(10, 3)).toBe('30 requests to the target (10 × 3 turns)')
  })

  it('sums up an earlier replay', () => {
    expect(sentAgainText({ status: 'completed', hits: 7, total: 10, sent: 10 })).toBe('Sent again: 7 of 10')
    expect(sentAgainText({ status: 'running', hits: null, total: null, sent: null })).toBe('Sent again: running')
    expect(sentAgainText({ status: 'completed', hits: 0, total: 0, sent: 3 })).toBe('Sent again: 3 times, no verdict')
    expect(sentAgainText({ status: 'failed', hits: null, total: null, sent: null })).toBe('Sent again: nothing recorded')
  })

  it('names verdicts in the words of the module', () => {
    expect(verdictText(true, 'Detected')).toBe('Detected')
    expect(verdictText(false, 'Correct')).toBe('Not Correct')
    expect(verdictText(null, 'Detected')).toBe('No Verdict')
    expect(originalText({ original: true, label: 'Detected' }, false)).toBe('The original reply: detected.')
    expect(originalText({ original: true, label: 'Detected' }, true)).toBe('')
    expect(originalText({ original: null, label: 'Detected' }, false)).toBe('')
  })
})
