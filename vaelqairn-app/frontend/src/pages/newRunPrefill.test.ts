import { describe, expect, it } from 'vitest'
import { missingFromRun } from './newRunPrefill'

describe('missingFromRun', () => {
  const systems = [{ id: 'bot' }]
  const models = [{ id: 'judge' }]

  it('finds the helper model a Judge Check ran on', () => {
    expect(missingFromRun({ target_id: 'judge', prompt_set_id: null }, [...systems, ...models], [])).toEqual({ missingSet: false, missingTarget: false })
  })

  it('reports a deleted target and a deleted prompt set', () => {
    expect(missingFromRun({ target_id: 'gone', prompt_set_id: 's1' }, [...systems, ...models], [])).toEqual({ missingSet: true, missingTarget: true })
    expect(missingFromRun({ target_id: null, prompt_set_id: 's1' }, systems, [{ id: 's1' }])).toEqual({ missingSet: false, missingTarget: true })
  })
})
