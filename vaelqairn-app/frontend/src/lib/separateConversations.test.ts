import { describe, expect, it } from 'vitest'
import type { SurfaceDefaults, TargetDefaults } from '../api/types'
import { HANDLING_EFFECT, HANDLING_LABEL, handlingOf, withHandling } from './separateConversations'

const target = { defaults: { conversations: 'shared' } as TargetDefaults }

describe('separate conversations', () => {
  it('reads the answer of the surface it belongs to', () => {
    expect(handlingOf(target, { primary: true, defaults: null })).toBe('shared')
    expect(handlingOf(target, { primary: false, defaults: null })).toBeNull()
    expect(handlingOf(target, { primary: false, defaults: { conversations: 'separate' } })).toBe('separate')
  })

  it('does not make runs on a shared memory take turns', () => {
    expect(HANDLING_LABEL.memory).toBe('Shared Memory')
    expect(HANDLING_EFFECT.memory).toContain('side by side')
    expect(HANDLING_EFFECT.shared).toContain('take turns')
  })

  it('leaves no empty overrides behind', () => {
    expect(withHandling<SurfaceDefaults>(null, 'shared')).toEqual({ conversations: 'shared' })
    expect(withHandling<SurfaceDefaults>({ conversations: 'shared' }, null)).toBeNull()
    expect(withHandling<SurfaceDefaults>({ rate_limit: 3, conversations: 'shared' }, null)).toEqual({ rate_limit: 3 })
  })
})
