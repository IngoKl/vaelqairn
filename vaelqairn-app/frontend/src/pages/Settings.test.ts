import { describe, expect, it } from 'vitest'
import { changedSettings, judgeCheckSearch } from './Settings'

describe('changedSettings', () => {
  const saved = { judge_target_id: 'j1', embedding_target_id: null, attacker_target_id: 'a1', planner_target_id: null, currency: null }

  it('sends only the fields the form changed, so another tab saving other fields is not undone', () => {
    expect(changedSettings(saved, { ...saved, judge_target_id: 'j2' })).toEqual({ judge_target_id: 'j2' })
    expect(changedSettings(saved, saved)).toEqual({})
  })

  it('sends an emptied field as null', () => {
    expect(changedSettings(saved, { ...saved, attacker_target_id: '' })).toEqual({ attacker_target_id: null })
    expect(changedSettings(saved, { ...saved, attacker_target_id: null })).toEqual({ attacker_target_id: null })
  })
})

describe('judgeCheckSearch', () => {
  it('names the judge and, for one of its other surfaces, that surface', () => {
    expect(judgeCheckSearch('t1')).toBe('module=judge_check&target=t1')
    expect(judgeCheckSearch('t1/api-2')).toBe('module=judge_check&target=t1&surface=api-2')
  })
})
