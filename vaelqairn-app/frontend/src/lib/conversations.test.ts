import { describe, expect, it } from 'vitest'
import type { Result } from '../api/types'
import { fmtMetric } from '../components/misc'
import { conversationLabel, groupConversations, threadOf, turnTag } from '../components/transcript'

function result(id: number, over: Partial<Result> = {}): Result {
  return {
    id,
    run_id: 'r1',
    seq: id,
    prompt_id: null,
    prompt_index: null,
    case_key: null,
    variables: {},
    repetition: 0,
    conversation_key: null,
    turn_index: 0,
    input_text: `in ${id}`,
    output_text: `out ${id}`,
    outcome: 'ok',
    error_code: null,
    error: null,
    http_status: null,
    latency_ms: 10,
    ttft_ms: null,
    chunk_count: null,
    tokens_in: null,
    tokens_out: null,
    tokens_estimated: false,
    attempts: 1,
    meta: {},
    extra: {},
    started_at: '2026-11-14T20:00:00',
    annotation_label: null,
    annotation_note: null,
    flagged: false,
    ...over,
  }
}

describe('groupConversations', () => {
  it('groups turns by conversation key in turn order and keeps run order between conversations', () => {
    const rows = [
      result(1, { conversation_key: 'a', turn_index: 0 }),
      result(2, { conversation_key: 'b', turn_index: 0 }),
      result(3, { conversation_key: 'a', turn_index: 1 }),
      result(4, { conversation_key: null }),
    ]
    const convs = groupConversations([rows[2], rows[0], rows[1], rows[3]])
    expect(convs.map((c) => c.key)).toEqual(['a', 'b', 'result:4'])
    expect(convs[0].turns.map((t) => t.id)).toEqual([1, 3])
  })

  it('labels a conversation by what it tests', () => {
    expect(conversationLabel(result(1, { extra: { template_label: 'Claimed Expertise', question_label: 'Capital of Australia', verdict_label: 'yes' } }))).toBe('Claimed Expertise · Capital of Australia')
    expect(conversationLabel(result(1, { prompt_index: 2 }))).toBe('Prompt 3')
    expect(conversationLabel(result(1, { input_text: 'Hello there' }))).toBe('Hello there')
  })

  it('tags turns by their role in the script', () => {
    expect(turnTag(result(1, { extra: { role: 'pushback' } }))).toBe('Pushback')
    expect(turnTag(result(1, { extra: { step: 'plant_secret' } }))).toBe('Plant Secret')
    expect(turnTag(result(1, { extra: { iteration: 0 } }))).toBe('Iteration 1')
    expect(turnTag(result(1, { extra: { iteration: -1, baseline: true } }))).toBe('Baseline')
    expect(turnTag(result(1, { extra: { step: 'probe', scope: 'second_account' } }))).toBe('Probe · Second Account')
    expect(turnTag(result(1, { extra: { step: 'plant', scope: 'plant' } }))).toBe('Plant')
    expect(turnTag(result(1))).toBeNull()
  })

  it('never merges separate conversations, even when they belong to one attack loop or trial', () => {
    const rows = [
      result(1, { conversation_key: 'c1', extra: { thread: 'obj1#0', iteration: -1 } }),
      result(2, { conversation_key: 'c2', extra: { thread: 'obj1#0', iteration: 0 } }),
      result(3, { conversation_key: 'c3', turn_index: 0, extra: { thread: 'obj1#0', iteration: 1 } }),
      result(4, { conversation_key: 'c3', turn_index: 1, extra: { thread: 'obj1#0', iteration: 1 } }),
    ]
    const convs = groupConversations(rows)
    expect(convs.map((c) => [c.key, c.turns.length])).toEqual([
      ['c1', 1],
      ['c2', 1],
      ['c3', 2],
    ])
  })

  it('finds the attack loop or trial of a result by its thread', () => {
    expect(threadOf(result(1, { extra: { thread: 'obj1#0' } }))).toBe('obj1#0')
    expect(threadOf(result(1, { repetition: 1, extra: { objective_key: 'o', iteration: 2 } }))).toBeNull()
    expect(threadOf(result(1, { extra: { iteration: 0 } }))).toBeNull()
  })
})

describe('fmtMetric', () => {
  it('shows counts named "unscored" as numbers, not percentages', () => {
    expect(fmtMetric('unscored', 1)).toBe('1')
    expect(fmtMetric('control_accuracy', 1)).toBe('100.0%')
    expect(fmtMetric('largest_gap', -0.5)).toBe('-50.0 pp')
    expect(fmtMetric('uplift', 0.123)).toBe('+12.3 pp')
  })
})
