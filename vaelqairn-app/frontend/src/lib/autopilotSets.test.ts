import { expect, test } from 'vitest'
import type { PromptSet } from '../api/types'
import { choosableSets } from './autopilotSets'

const set = (name: string, tags: string[] = [], prompt_count = 3) => ({ id: name, name, tags, prompt_count, description: '' }) as unknown as PromptSet

test('own sets come apart from installed packs, without what no test can send', () => {
  const { own, written, installed } = choosableSets([set('Zebra'), set('Bank', ['autopilot', 'module:jailbreak']), set('Pack', ['pack:jailbreak']), set('Wrappers', ['bypasses']), set('Exam', ['benchmark']), set('Empty', [], 0)])
  expect(own.map((s) => s.name)).toEqual(['Zebra'])
  expect(written.map((s) => s.name)).toEqual(['Bank'])
  expect(installed.map((s) => s.name)).toEqual(['Pack'])
})
