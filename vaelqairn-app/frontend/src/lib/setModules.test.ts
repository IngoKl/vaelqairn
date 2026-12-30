import { describe, expect, it } from 'vitest'
import { eligibleModuleIds, setMatches, setTarget } from './setModules'

const modules = [
  { id: 'batch', pack: null, prompt_set: 'required' as const },
  { id: 'chat', pack: null, prompt_set: 'none' as const },
  { id: 'prompt_injection', pack: 'prompt_injection', prompt_set: 'optional' as const },
  { id: 'jailbreak', pack: 'jailbreak', prompt_set: 'optional' as const },
]

describe('prompt set ↔ module matching', () => {
  it('general sets work with every module that takes a prompt set', () => {
    const general = { tags: ['demo'] }
    expect(setTarget(general, modules).general).toBe(true)
    expect(setMatches(general, 'batch', modules)).toBe(true)
    expect(setMatches(general, 'jailbreak', modules)).toBe(true)
    expect(setMatches(general, 'chat', modules)).toBe(false)
  })

  it('pack sets belong to their module; module: tags add modules', () => {
    const pack = { tags: ['security', 'pack:prompt_injection', 'module:batch'] }
    expect(setTarget(pack, modules)).toEqual({ general: false, moduleIds: ['prompt_injection', 'batch'], bypasses: false, explicit: false })
    expect(setMatches(pack, 'prompt_injection', modules)).toBe(true)
    expect(setMatches(pack, 'jailbreak', modules)).toBe(false)
    expect(setMatches(pack, '', modules)).toBe(true)
  })

  it('an explicit module list overrides the automatic rules', () => {
    const general = { tags: ['demo'], modules: ['jailbreak'] }
    expect(setTarget(general, modules)).toEqual({ general: false, moduleIds: ['jailbreak'], bypasses: false, explicit: true })
    expect(setMatches(general, 'jailbreak', modules)).toBe(true)
    expect(setMatches(general, 'batch', modules)).toBe(false)
    const pack = { tags: ['pack:prompt_injection'], modules: ['prompt_injection', 'batch'] }
    expect(setMatches(pack, 'batch', modules)).toBe(true)
    expect(eligibleModuleIds({ tags: ['demo'] }, modules)).toEqual(['batch', 'prompt_injection', 'jailbreak'])
    expect(setMatches({ tags: [], modules: [] }, 'batch', modules)).toBe(false)
  })

  it('custom bypass sets have their own filter and fit no module (as eligibility.py)', () => {
    const b = { tags: ['bypasses', 'pack:bypasses'] }
    expect(setMatches(b, 'bypasses', modules)).toBe(true)
    expect(setMatches(b, 'batch', modules)).toBe(false)
    // module: / pack: tags and an explicit list don't turn {text} wrappers into a module's prompts.
    const tagged = { tags: ['bypasses', 'pack:jailbreak', 'module:batch'] }
    expect(setTarget(tagged, modules).moduleIds).toEqual([])
    expect(setMatches(tagged, 'jailbreak', modules)).toBe(false)
    expect(setMatches(tagged, 'batch', modules)).toBe(false)
    const listed = { tags: ['bypasses'], modules: ['batch'] }
    expect(eligibleModuleIds(listed, modules)).toEqual([])
    expect(setMatches(listed, 'batch', modules)).toBe(false)
    expect(setMatches(listed, 'bypasses', modules)).toBe(true)
  })

  it('never offers a module that takes no prompt set, even when listed or tagged', () => {
    expect(eligibleModuleIds({ tags: [], modules: ['chat', 'batch'] }, modules)).toEqual(['batch'])
    expect(eligibleModuleIds({ tags: ['module:chat', 'module:batch'] }, modules)).toEqual(['batch'])
    expect(setMatches({ tags: [], modules: ['chat'] }, 'chat', modules)).toBe(false)
    // An id the app doesn't know (a removed plugin) stays listed: nothing says it takes no set.
    expect(eligibleModuleIds({ tags: [], modules: ['gone'] }, modules)).toEqual(['gone'])
  })
})
