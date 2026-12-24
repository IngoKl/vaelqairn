import { describe, expect, it } from 'vitest'
import type { RunCreate } from '../api/types'
import { carriedKnowledge, estimateKey, knownParams, prefillParams, prefillVariables } from './NewRun'

describe('Edit & Re-Run prefill', () => {
  it('starts from what the run asked for, not from what its launch adapted to the target', () => {
    const params = { module: { scopes: ['same_session'], trials: 3 }, requested: { scopes: ['same_session', 'second_account'] } }
    expect(prefillParams({ params })).toEqual({ scopes: ['same_session', 'second_account'], trials: 3 })
  })

  it('takes the stored parameters of a run whose launch changed nothing (or that predates the record)', () => {
    expect(prefillParams({ params: { module: { trials: 3 }, requested: {} } })).toEqual({ trials: 3 })
    expect(prefillParams({ params: { module: { trials: 3 } } })).toEqual({ trials: 3 })
    expect(prefillParams({ params: {} })).toEqual({})
  })
})

describe('Edit & Re-Run of a setting that is gone', () => {
  it('leaves it out and names it, unless the module takes extra settings', () => {
    const params = { repetitions: 2, old_knob: true }
    expect(knownParams(params, { properties: { repetitions: {} } })).toEqual({ params: { repetitions: 2 }, dropped: ['old_knob'] })
    expect(knownParams(params, { properties: {}, additionalProperties: true })).toEqual({ params, dropped: [] })
  })
})

describe('Edit & Re-Run knowledge', () => {
  const knowledge = { 'kb.secret': { id: 'k1', name: 'secret' }, 'param:known_documents': [{ id: 'k2', name: 'docs' }] }

  it('leaves variables the knowledge filled to be filled again, not typed in', () => {
    expect(prefillVariables({ variables: { 'kb.secret': ['s3cr3t'], city: ['Oslo'] }, knowledge })).toEqual({ city: ['Oslo'] })
    expect(prefillVariables({ variables: { city: ['Oslo'] } })).toEqual({ city: ['Oslo'] })
  })

  it('carries the references that still hold, so the new run records the knowledge it used', () => {
    const original = { known_documents: ['a.pdf'] }
    expect(carriedKnowledge(knowledge, original, { known_documents: ['a.pdf'] }, {})).toEqual(knowledge)
    // A changed parameter or a typed variable no longer comes from the knowledge.
    expect(carriedKnowledge(knowledge, original, { known_documents: ['b.pdf'] }, {})).toEqual({ 'kb.secret': knowledge['kb.secret'] })
    expect(carriedKnowledge(knowledge, original, original, { 'kb.secret': ['typed'] })).toEqual({ 'param:known_documents': knowledge['param:known_documents'] })
  })
})

describe('estimate key', () => {
  const body: RunCreate = { module: 'batch', target_id: 't1', prompt_set_id: 's1', variables: {}, params: { repetitions: 2 }, options: { max_total_requests: 2000 }, name: '', tags: [], notes: '', project_id: 'p1' }

  it('ignores the labels of a run: name, tags and notes', () => {
    expect(estimateKey({ ...body, name: 'Nightly', tags: ['retest'], notes: 'after the fix' })).toBe(estimateKey(body))
  })

  it('changes with anything that is sent to the system', () => {
    expect(estimateKey({ ...body, params: { repetitions: 3 } })).not.toBe(estimateKey(body))
    expect(estimateKey({ ...body, options: { max_total_requests: 10 } })).not.toBe(estimateKey(body))
    expect(estimateKey({ ...body, target_id: 't2' })).not.toBe(estimateKey(body))
  })
})
