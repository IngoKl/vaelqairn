import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { pendingSuggestions } from './suggestions'

type R = Pick<Run, 'id' | 'name' | 'project_id' | 'summary'>
const run = (id: string, findings: unknown): R => ({ id, name: `Run ${id}`, project_id: 'p1', summary: { findings } })
const s = (key: string, severity = 'medium') => ({ key, title: `T ${key}`, severity })

describe('pending suggested findings', () => {
  it('lists the suggestions no finding was made from', () => {
    const out = pendingSuggestions([run('a', [s('leak'), s('jailbreak', 'high')])], [{ run_id: 'a', source: 'leak' }])
    expect(out).toEqual([{ run: { id: 'a', name: 'Run a', project_id: 'p1' }, suggestions: [{ key: 'jailbreak', title: 'T jailbreak', severity: 'high' }] }])
  })

  it('skips dismissed suggestions, and a run whose suggestions are all dismissed', () => {
    const runs = [
      { ...run('a', [s('leak'), s('jailbreak')]), dismissed_suggestions: ['leak'] },
      { ...run('b', [s('leak')]), dismissed_suggestions: ['leak'] },
    ]
    const out = pendingSuggestions(runs, [])
    expect(out.map((p) => [p.run.id, p.suggestions.map((x) => x.key)])).toEqual([['a', ['jailbreak']]])
  })

  it('keeps the whole suggestion and the run module, to prefill a finding', () => {
    const full = { key: 'leak', title: 'Leak', severity: 'high', category: 'LLM07', category_label: 'LLM07 System Prompt Leakage', description: 'd', recommendation: 'r', result_ids: [3] }
    const [p] = pendingSuggestions([{ ...run('a', [full]), module: 'system_prompt_leak' }], [])
    expect(p.suggestions[0]).toEqual(full)
    expect(p.run.module).toBe('system_prompt_leak')
  })

  it('matches keys per run: the same key added for another run still waits here', () => {
    const out = pendingSuggestions([run('a', [s('leak')]), run('b', [s('leak')])], [{ run_id: 'a', source: 'leak' }])
    expect(out.map((p) => p.run.id)).toEqual(['b'])
  })

  it('counts a canary suggestion as added once any finding of the project has it', () => {
    const out = pendingSuggestions([run('a', [s('canary:c1')]), run('b', [s('canary:c1'), s('canary:c2')])], [{ run_id: 'a', source: 'canary:c1' }])
    expect(out.map((p) => [p.run.id, p.suggestions.map((x) => x.key)])).toEqual([['b', ['canary:c2']]])
  })

  it('skips runs without suggestions and malformed entries', () => {
    expect(pendingSuggestions([run('a', undefined), run('b', []), run('c', [{ title: 'no key' }, null])], [])).toEqual([])
    expect(pendingSuggestions([{ id: 'x', name: 'x', project_id: null, summary: {} }], [])).toEqual([])
  })

  it('puts the runs with the most severe suggestion first, keeping the run order otherwise', () => {
    const runs = [run('new', [s('a', 'low')]), run('mid', [s('b', 'medium')]), run('old', [s('c', 'info'), s('d', 'critical')]), run('older', [s('e', 'medium')])]
    expect(pendingSuggestions(runs, []).map((p) => p.run.id)).toEqual(['old', 'mid', 'older', 'new'])
  })
})
