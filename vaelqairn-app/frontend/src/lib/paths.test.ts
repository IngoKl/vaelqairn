import { describe, expect, it } from 'vitest'
import { chatPath, findingPath, newTargetPath, normalizeSearch, parseProjectPath, projectPath, runDetailPath, runPath, sectionPath, switchProjectPath, targetEditPath } from './paths'

const run = { id: 'r1', module: 'batch', project_id: 'p1' }
const chat = { id: 'c1', module: 'chat', project_id: 'p1' }

describe('project paths', () => {
  it('builds project URLs', () => {
    expect(projectPath('p1')).toBe('/projects/p1')
    expect(projectPath('p1', 'runs')).toBe('/projects/p1/runs')
    expect(projectPath('p1', '/new-run?module=batch')).toBe('/projects/p1/new-run?module=batch')
    expect(projectPath('a b')).toBe('/projects/a%20b')
  })

  it('opens runs, chats and findings in their project', () => {
    expect(runPath(run)).toBe('/projects/p1/runs/r1')
    expect(runPath(run, 'tab=results')).toBe('/projects/p1/runs/r1?tab=results')
    expect(runPath(chat)).toBe('/projects/p1/chat/c1')
    expect(runDetailPath(chat)).toBe('/projects/p1/runs/c1')
    expect(chatPath(chat)).toBe('/projects/p1/chat/c1')
    expect(findingPath({ id: 'f1', project_id: 'p1' })).toBe('/projects/p1/findings?id=f1')
    // without a project (the server always assigns one): the projects home
    expect(runPath({ ...run, project_id: null })).toBe('/') // never sent: no dead /runs/… URL
    expect(findingPath({ id: 'f1', project_id: null })).toBe('/')
    expect(targetEditPath('t 1')).toBe('/targets/t%201/edit')
    expect([newTargetPath(), newTargetPath('import'), newTargetPath('chat', 'join=p1')]).toEqual(['/targets/new', '/targets/new?from=import', '/targets/new?from=chat&join=p1'])
  })

  it('normalizes query strings', () => {
    expect(normalizeSearch('')).toBe('')
    expect(normalizeSearch('?')).toBe('')
    expect(normalizeSearch('a=1')).toBe('?a=1')
    expect(normalizeSearch('?a=1')).toBe('?a=1')
    expect(normalizeSearch(null)).toBe('')
  })

  it('parses and switches project URLs', () => {
    expect(parseProjectPath('/projects/p1/runs/r1')).toEqual({ projectId: 'p1', section: 'runs', rest: '/r1' })
    expect(parseProjectPath('/projects/p1')).toEqual({ projectId: 'p1', section: null, rest: '' })
    expect(parseProjectPath('/targets')).toBeNull()
    expect(parseProjectPath('/projects/a%20b/notes')).toEqual({ projectId: 'a b', section: 'notes', rest: '' })
    // a malformed escape in a hand-typed URL must not throw (the sidebar parses every URL)
    expect(parseProjectPath('/projects/%E0%A4%A/runs')).toEqual({ projectId: '%E0%A4%A', section: 'runs', rest: '' })
    expect(switchProjectPath('/projects/%/runs', 'p2')).toBe('/projects/p2/runs')
    expect(switchProjectPath('/projects/p1/runs/r1', 'p2')).toBe('/projects/p2/runs')
    expect(switchProjectPath('/projects/p1/report', 'p2')).toBe('/projects/p2/report')
    expect(switchProjectPath('/projects/p1', 'p2')).toBe('/projects/p2')
    expect(switchProjectPath('/targets', 'p2')).toBe('/projects/p2')
  })
})

describe('sectionPath', () => {
  it('builds a project page with its query', () => {
    expect(sectionPath('p1', 'new-run', 'target=t1&set=s2')).toBe('/projects/p1/new-run?target=t1&set=s2')
    expect(sectionPath('p1', 'chat', '?target=t1')).toBe('/projects/p1/chat?target=t1')
    expect(sectionPath('p 1', 'runs')).toBe('/projects/p%201/runs')
  })
})
