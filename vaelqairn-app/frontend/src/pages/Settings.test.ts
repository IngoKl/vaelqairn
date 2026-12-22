import { describe, expect, it } from 'vitest'
import { changedSettings } from './Settings'

describe('changedSettings', () => {
  const saved = { judge_target_id: 'j1', embedding_target_id: null, attacker_target_id: 'a1' }

  it('sends only the fields the form changed, so another tab saving other fields is not undone', () => {
    expect(changedSettings(saved, { ...saved, judge_target_id: 'j2' })).toEqual({ judge_target_id: 'j2' })
    expect(changedSettings(saved, saved)).toEqual({})
  })

  it('sends an emptied field as null', () => {
    expect(changedSettings(saved, { ...saved, attacker_target_id: '' })).toEqual({ attacker_target_id: null })
    expect(changedSettings(saved, { ...saved, attacker_target_id: null })).toEqual({ attacker_target_id: null })
  })
})
