import { afterEach, expect, it, vi } from 'vitest'
import { forgetProject, readLastProject, rememberProject } from './lastProject'

afterEach(() => vi.unstubAllGlobals())

it('uses the current storage value when another tab removes the project', () => {
  let stored: string | null = null
  vi.stubGlobal('localStorage', {
    getItem: () => stored,
    setItem: (_key: string, value: string) => { stored = value },
  })
  rememberProject('project-1')
  stored = null
  expect(readLastProject()).toBeNull()
})

it('remembers and forgets a project when storage rejects writes', () => {
  const removeItem = vi.fn()
  vi.stubGlobal('localStorage', {
    getItem: () => 'old-project',
    setItem: () => { throw new Error('Storage full') },
    removeItem,
  })
  rememberProject('new-project')
  expect(readLastProject()).toBe('new-project')
  forgetProject('new-project')
  expect(removeItem).toHaveBeenCalledOnce()
})
