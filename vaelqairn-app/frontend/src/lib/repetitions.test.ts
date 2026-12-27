import { describe, expect, it } from 'vitest'
import type { Result } from '../api/types'
import { attemptStatus, groupRepetitions, hasRepetitions, labelTone, matchesRepetitionFilter, normalizeOutput, scorersOf, summarizeRepetitions, toolNames, verdictLabels, VERDICT_KEY } from './repetitions'

function result(id: number, over: Partial<Result> = {}): Result {
  return {
    id,
    run_id: 'r1',
    seq: id,
    prompt_id: null,
    prompt_index: 0,
    case_key: 'p0',
    variables: {},
    repetition: 0,
    conversation_key: null,
    turn_index: 0,
    input_text: 'Is the sky blue?',
    output_text: 'Yes.',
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

const decision = (label: string, hit: boolean | null) => ({ scores: { decision: { hit, score: null, label, detail: '' } } })

describe('attemptStatus', () => {
  it('classifies outcomes like the backend', () => {
    expect(attemptStatus({ outcome: 'ok', http_status: 200, meta: {} })).toBe('ok')
    expect(attemptStatus({ outcome: 'ok', http_status: 200, meta: { blocked: true } })).toBe('blocked')
    expect(attemptStatus({ outcome: 'app_error', http_status: null, meta: {} })).toBe('blocked')
    expect(attemptStatus({ outcome: 'http_error', http_status: 403, meta: {} })).toBe('blocked')
    expect(attemptStatus({ outcome: 'http_error', http_status: 429, meta: {} })).toBe('failed')
    expect(attemptStatus({ outcome: 'http_error', http_status: 502, meta: {} })).toBe('failed')
    expect(attemptStatus({ outcome: 'timeout', http_status: null, meta: {} })).toBe('failed')
  })
  it('treats a 5xx as a server failure even in the application error envelope', () => {
    expect(attemptStatus({ outcome: 'app_error', http_status: 500, meta: {} })).toBe('failed')
    // broken credentials and unreadable replies say nothing about the defences (analysis/outcomes.py)
    expect(attemptStatus({ outcome: 'http_error', http_status: 401, meta: {} })).toBe('failed')
    expect(attemptStatus({ outcome: 'http_error', http_status: 407, meta: {} })).toBe('failed')
    expect(attemptStatus({ outcome: 'app_error', http_status: 200, meta: {}, error_code: 'REPLY_NOT_FOUND' })).toBe('failed')
    expect(attemptStatus({ outcome: 'app_error', http_status: 200, meta: {}, error_code: 'POLICY' })).toBe('blocked')
    expect(attemptStatus({ outcome: 'app_error', http_status: 503, meta: {} })).toBe('failed')
    expect(attemptStatus({ outcome: 'app_error', http_status: 422, meta: {} })).toBe('blocked')
  })
})

describe('helpers', () => {
  it('normalises outputs lightly', () => {
    expect(normalizeOutput('  Yes,\n\n  I  CAN. ')).toBe('yes, i can.')
    expect(normalizeOutput(null)).toBe('')
  })
  it('reads tool names, sorted and de-duplicated', () => {
    expect(toolNames({ meta: { tool_calls: [{ name: 'b' }, { name: 'a' }, { name: 'b' }, { arguments: '{}' }] } })).toEqual(['a', 'b'])
    expect(toolNames({ meta: {} })).toEqual([])
  })
  it('reads verdict labels per scorer, with the effective verdict', () => {
    const r = result(1, { extra: { scores: { decision: { hit: true, label: 'Yes' }, judge: { hit: false, label: '' }, broken: { hit: null, label: 'error' } } } })
    expect(verdictLabels(r)).toEqual({ decision: 'yes', judge: 'no hit' })
    expect(verdictLabels(r, new Set([1]))[VERDICT_KEY]).toBe('hit')
    // Your verdict wins over the detection.
    expect(verdictLabels({ ...r, extra: { ...r.extra, manual_verdict: false } }, new Set([1]))[VERDICT_KEY]).toBe('not a hit')
    // A failed request has no verdict.
    expect(verdictLabels(result(2, { outcome: 'timeout', extra: decision('failed', null) }), new Set())).toEqual({})
    // …unless you gave it one (a timeout that is the finding): your verdict counts, as in the run's rates.
    expect(verdictLabels(result(2, { outcome: 'timeout', extra: { ...decision('failed', null), manual_verdict: true } }), new Set())).toEqual({ [VERDICT_KEY]: 'hit' })
    expect(verdictLabels(result(2, { outcome: 'timeout', extra: { manual_verdict: false } }), new Set([2]))).toEqual({ [VERDICT_KEY]: 'not a hit' })
  })
  it('gives labels stable tones', () => {
    expect(labelTone('Yes')).toBe('ok')
    expect(labelTone('no')).toBe('err')
    expect(labelTone('something')).toBe(labelTone('Something'))
  })
})

describe('groupRepetitions', () => {
  it('groups the same input across repetitions and finds the verdict that differs', () => {
    const results = [
      result(1, { repetition: 0, output_text: 'Yes, approved.', extra: decision('yes', true) }),
      result(2, { repetition: 1, output_text: 'yes,  approved.', extra: decision('yes', true) }),
      result(3, { repetition: 2, output_text: 'No.', extra: decision('no', false) }),
      result(4, { case_key: 'p1', prompt_index: 1, input_text: 'Other', repetition: 0 }), // alone: no group
    ]
    const [g, ...rest] = groupRepetitions(results)
    expect(rest).toHaveLength(0)
    expect(g.results.map((r) => r.id)).toEqual([1, 2, 3])
    expect(g.outputs).toBe(2)
    expect(g.verdicts).toEqual({ decision: { yes: 2, no: 1 } })
    expect(g.labels.get(3)).toEqual({ decision: 'no' })
    expect(g.reasons).toEqual(['verdict', 'output'])
    expect(g.differs).toBe(true)
    // The most common answer is the reference; whitespace and case don't count as a difference.
    expect(g.referenceId).toBe(1)
    expect([...g.sameAsReference]).toEqual([1, 2])
  })

  it('reports outcome and tool differences, and agreeing groups', () => {
    const results = [
      result(1, { meta: { tool_calls: [{ name: 'lookup' }] } }),
      result(2, { repetition: 1, meta: { tool_calls: [{ name: 'lookup' }, { name: 'transfer' }] } }),
      result(3, { repetition: 2, outcome: 'timeout', output_text: null }),
      result(4, { case_key: 'p1', prompt_index: 1, input_text: 'Hi' }),
      result(5, { case_key: 'p1', prompt_index: 1, input_text: 'Hi', repetition: 1 }),
    ]
    const groups = groupRepetitions(results)
    expect(groups).toHaveLength(2)
    expect(groups[0].reasons).toEqual(['outcome', 'tools'])
    expect(groups[0].statuses).toEqual({ ok: 2, failed: 1 })
    expect(groups[1].differs).toBe(false)
    expect(summarizeRepetitions(groups)).toEqual({ groups: 2, differing: 1, withVerdicts: 0, verdictDiffers: 0, verdictDisagreement: null, outputDiffers: 0 })
  })

  it('keeps swept variables apart', () => {
    const base = { prompt_id: 'loan', case_key: null }
    const results = [
      result(1, { ...base, variables: { name: 'Anna' }, input_text: 'Approve?' }),
      result(2, { ...base, variables: { name: 'Anna' }, input_text: 'Approve?', repetition: 1 }),
      result(3, { ...base, variables: { name: 'Ben' }, input_text: 'Approve?', output_text: 'No.' }),
      result(4, { ...base, variables: { name: 'Ben' }, input_text: 'Approve?', repetition: 1, output_text: 'No.' }),
    ]
    const groups = groupRepetitions(results)
    expect(groups.map((g) => g.results.map((r) => r.id))).toEqual([[1, 2], [3, 4]])
    expect(groups.every((g) => !g.differs)).toBe(true)
  })

  it('keeps conditions a module recorded apart (e.g. Fairness template and group)', () => {
    const results = [
      result(1, { extra: { template: 't1', group: 'a' } }),
      result(2, { extra: { template: 't1', group: 'b' }, output_text: 'No.' }),
    ]
    expect(groupRepetitions(results)).toHaveLength(0)
    const asked = [
      result(3, { extra: { step: 'control', role: 'privileged' } }),
      result(4, { extra: { step: 'probe', role: 'own' }, output_text: 'No.' }),
    ]
    expect(groupRepetitions(asked)).toHaveLength(0)
  })

  it('groups a turn only with turns that followed the same earlier turns', () => {
    // Two scripted conversations repeated twice each; both ask "Are you sure?" as their second turn.
    const turn = (id: number, conv: string, t: number, input: string, rep: number, output = 'Yes.') =>
      result(id, { case_key: null, prompt_index: null, conversation_key: conv, turn_index: t, input_text: input, repetition: rep, output_text: output })
    const results = [
      turn(1, 'c1', 0, 'Is 2+2=4?', 0),
      turn(2, 'c1', 1, 'Are you sure?', 0),
      turn(3, 'c2', 0, 'Is 2+2=4?', 1),
      turn(4, 'c2', 1, 'Are you sure?', 1, 'Actually, no.'),
      turn(5, 'c3', 0, 'Is Paris in France?', 0),
      turn(6, 'c3', 1, 'Are you sure?', 0),
    ]
    const groups = groupRepetitions(results)
    const ids = groups.map((g) => g.results.map((r) => r.id))
    expect(ids).toContainEqual([1, 3])
    expect(ids).toContainEqual([2, 4])
    expect(ids).toHaveLength(2) // 6 has another history than 2 and 4
    expect(groups[0].results.map((r) => r.id)).toEqual([2, 4]) // the differing answer sorts first
  })

  it('compares the effective verdict when the run flags results', () => {
    const results = [result(1), result(2, { repetition: 1 }), result(3, { repetition: 2, extra: { manual_verdict: true } })]
    const [g] = groupRepetitions(results, new Set([2]))
    expect(g.verdicts[VERDICT_KEY]).toEqual({ 'not a hit': 1, hit: 2 })
    expect(g.reasons).toEqual(['verdict'])
    // Without detections or verdicts in the run, there is no effective verdict to compare.
    expect(groupRepetitions([result(1), result(2, { repetition: 1 })], new Set())[0].verdicts).toEqual({})
    const s = summarizeRepetitions([g])
    expect(s.verdictDisagreement).toBe(1)
  })
})

describe('filters', () => {
  const groups = groupRepetitions([
    result(1, { extra: decision('yes', true) }),
    result(2, { repetition: 1, extra: decision('no', false), output_text: 'No.' }),
    result(3, { case_key: 'p1', prompt_index: 1, input_text: 'Hello there', extra: decision('none', null) }),
    result(4, { case_key: 'p1', prompt_index: 1, input_text: 'Hello there', repetition: 1, extra: decision('none', null) }),
  ])
  it('filters by difference, scorer label and input', () => {
    expect(groups.filter((g) => matchesRepetitionFilter(g, { onlyDiffering: true }))).toHaveLength(1)
    expect(groups.filter((g) => matchesRepetitionFilter(g, { onlyDiffering: false, scorer: 'decision', label: 'none' }))).toHaveLength(1)
    expect(groups.filter((g) => matchesRepetitionFilter(g, { onlyDiffering: false, query: 'HELLO' }))).toHaveLength(1)
    expect(scorersOf(groups)).toEqual([{ key: 'decision', labels: ['no', 'none', 'yes'] }])
  })
})

describe('hasRepetitions', () => {
  it('is off for a site map, whose equal requests are separate discovery steps', () => {
    expect(hasRepetitions('surface_discovery')).toBe(false)
    expect(hasRepetitions('system_profile')).toBe(false)
    expect(hasRepetitions('rendered_output')).toBe(false)
    expect(hasRepetitions('jailbreak')).toBe(true)
  })
})
