import { describe, expect, it } from 'vitest'
import { projectPatch } from './projects'

describe('projectPatch', () => {
  const engagement = { client: '', assessor: '', period_start: '', period_end: '', in_scope: '', out_of_scope: '', rules: '', classification: '' }
  const project = { name: 'Bank', description: 'd', tags: ['a'], target_ids: ['t1'], engagement, scope: { hosts: [], excluded: [] } }

  it('sends the changed fields with the values seen, so a field changed elsewhere is refused, not overwritten', () => {
    expect(projectPatch(project, { target_ids: ['t1', 't2'] })).toEqual({ target_ids: ['t1', 't2'], expected: { target_ids: ['t1'] } })
  })

  it('leaves out fields the form did not change (a run may have added a target meanwhile)', () => {
    expect(projectPatch(project, { name: 'Bank 2', description: 'd', target_ids: ['t1'] })).toEqual({ name: 'Bank 2', expected: { name: 'Bank' } })
    expect(projectPatch(project, { description: 'd' })).toEqual({ expected: {} })
  })
})
