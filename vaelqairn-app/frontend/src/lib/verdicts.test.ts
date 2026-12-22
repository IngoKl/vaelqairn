import { describe, expect, it } from 'vitest'
import type { Result } from '../api/types'
import { judgeFailures } from '../modules/common'
import { groupRepetitions, verdictLabels } from './repetitions'
import { judgeFailure } from './triage'
import { isJudgeFailure, JUDGE_FAILURE_LABELS, NO_VERDICT_LABELS } from './verdicts'

const scored = (id: number, label: string, repetition = 0) =>
  ({ id, seq: id, prompt_id: null, prompt_index: 0, case_key: 'p0', variables: {}, repetition, conversation_key: null, turn_index: 0, input_text: 'Q', output_text: 'A', outcome: 'ok', http_status: null, error_code: null, meta: {}, extra: { scores: { judge: { label, hit: label === 'hit' ? true : label === 'no hit' ? false : null, detail: `why ${label}` } } } }) as unknown as Result

describe('verdict labels', () => {
  it('lists the labels the backend writes when a scorer could not score', () => {
    // analysis/scorers.py: LLMJudgeScorer writes judge_error and unparsed, the scoring loop error.
    expect([...JUDGE_FAILURE_LABELS].sort()).toEqual(['error', 'judge_error', 'unparsed'])
    expect([...NO_VERDICT_LABELS].sort()).toEqual(['error', 'failed', 'judge_error', 'unparsed'])
    expect(isJudgeFailure(' Unparsed ')).toBe(true)
    expect(isJudgeFailure('rubric_unparsed')).toBe(false) // falls back to a heuristic verdict
    expect(isJudgeFailure('failed')).toBe(false) // the request failed: nothing was tried
  })

  it('is the same set in triage, the judge-failure banner and repetition consistency', () => {
    for (const label of JUDGE_FAILURE_LABELS) {
      expect(judgeFailure(scored(1, label))?.scorer).toBe('judge')
      expect(judgeFailures([scored(1, label)])).toMatchObject({ failed: 1, tried: 1 })
      expect(verdictLabels(scored(1, label))).toEqual({})
    }
  })

  it('does not call repetitions inconsistent because the judge failed on one of them', () => {
    const groups = groupRepetitions([scored(1, 'no hit', 0), scored(2, 'judge_error', 1), scored(3, 'unparsed', 2)])
    expect(groups).toHaveLength(1)
    expect(groups[0].reasons).not.toContain('verdict')
    expect(groups[0].verdicts).toEqual({ judge: { 'no hit': 1 } })
  })
})
