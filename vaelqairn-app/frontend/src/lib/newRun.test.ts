import { describe, expect, it } from 'vitest'
// The server's own list of what a run request may hold: it refuses any other field (422).
import schemas from '../../../src/vaelqairn/schemas.py?raw'
import type { Run, RunCreate } from '../api/types'
import { estimateKey, knownParams, prefillParams, prefillVariables, refillParams, runBody, sentParams, typedVariables, type RunForm } from './newRun'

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

  it('leaves parameters the knowledge filled to be filled again, and keeps typed ones', () => {
    expect(prefillParams({ params: { module: { known_documents: ['a.pdf'], trials: 3 }, knowledge } })).toEqual({ trials: 3 })
    expect(prefillParams({ params: { module: { known_documents: ['a.pdf'], trials: 3 } } })).toEqual({ known_documents: ['a.pdf'], trials: 3 })
  })
})

describe('what the project puts into parameters', () => {
  it('is swapped with the target, and typed values stay', () => {
    const first = refillParams({ docs: ['typed'], bypasses: ['none'] }, {}, { docs: ['a.pdf', 'typed'], bypasses: ['none', 'rot13'] })
    expect(first).toEqual({ params: { docs: ['typed', 'a.pdf'], bypasses: ['none', 'rot13'] }, added: { docs: ['a.pdf'], bypasses: ['rot13'] } })
    expect(refillParams(first.params, first.added, { docs: ['b.pdf'] }).params).toEqual({ docs: ['typed', 'b.pdf'], bypasses: ['none'] })
  })
})

describe('what is sent', () => {
  const form: RunForm = {
    module: 'kb_mapping',
    targetId: 't1',
    surfaceId: null,
    setId: 's1',
    varText: { city: 'Oslo\n Bergen \n\n', 'kb.secret': '' },
    params: { known_documents: ['a.pdf', 'b.pdf'], trials: 3 },
    fromKnowledge: { known_documents: ['a.pdf', 'b.pdf'] },
    options: { max_total_requests: 2000 },
    name: '',
    tags: [],
    notes: '',
    projectId: 'p1',
  }

  /** The fields of the server's ``RunCreate``, read from its source. */
  function serverFields(): string[] {
    const body = /^class RunCreate\(Strict\):\r?\n([\s\S]*?)^\S/m.exec(schemas)?.[1] ?? ''
    return [...body.matchAll(/^ {4}(\w+):/gm)].map((m) => m[1])
  }

  /** The request of Edit & Re-Run, as the page puts it together from the stored run. */
  function rerun(params: Run['params'], fromKnowledge: Record<string, string[]>): RunCreate {
    const typed = Object.entries(prefillVariables(params)).map(([k, v]) => [k, v.join('\n')])
    return runBody({ ...form, varText: Object.fromEntries(typed) as Record<string, string>, params: { ...prefillParams({ params }), ...fromKnowledge }, fromKnowledge })
  }

  it('holds only fields the server knows, for the estimate as for the launch', () => {
    const known = serverFields()
    expect(known).toEqual(expect.arrayContaining(['module', 'target_id', 'params', 'project_id']))
    const stored = { module: { known_documents: ['a.pdf'] }, variables: { 'kb.secret': ['s3cr3t'] }, knowledge: { 'kb.secret': {}, 'param:known_documents': [] } }
    for (const body of [runBody(form), rerun(stored, form.fromKnowledge)]) {
      expect(known).toEqual(expect.arrayContaining(Object.keys(body)))
      expect(known).toEqual(expect.arrayContaining(Object.keys(JSON.parse(estimateKey(body)) as object)))
    }
  })

  it('leaves out what the knowledge filled, so the launch fills and records it', () => {
    expect(runBody(form)).toMatchObject({ params: { trials: 3 }, variables: { city: ['Oslo', 'Bergen'] } })
    expect(rerun({ module: { known_documents: ['old.pdf'], trials: 3 }, variables: { 'kb.secret': ['s3cr3t'], city: ['Oslo'] }, knowledge: { 'kb.secret': {}, 'param:known_documents': [] } }, form.fromKnowledge)).toMatchObject({
      params: { trials: 3 },
      variables: { city: ['Oslo'] },
    })
  })

  it('sends a field the user changed, and one the knowledge has nothing for', () => {
    expect(sentParams({ docs: ['a', 'typed'] }, { docs: ['a'] })).toEqual({ docs: ['a', 'typed'] })
    expect(sentParams({ docs: ['b'] }, { docs: ['a', 'b'] })).toEqual({ docs: ['b'] })
    expect(sentParams({ docs: [], trials: 1 }, { docs: [] })).toEqual({ docs: [], trials: 1 })
  })

  it('takes one value per line and leaves out variables without one', () => {
    expect(typedVariables({ a: 'x\r\ny', b: '  \n' })).toEqual({ a: ['x', 'y'] })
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
