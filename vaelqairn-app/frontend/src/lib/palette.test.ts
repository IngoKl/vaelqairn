import { describe, expect, it } from 'vitest'
import { paletteItems, wordsMatch } from './palette'

const p = (id: string, name: string, at = '2026-01-01') => ({ id, name, updated_at: at, last_activity_at: at })

describe('palette', () => {
  it('matches word starts', () => {
    expect(wordsMatch('New Run', 'new r')).toBe(true)
    expect(wordsMatch('Prompt Sets', 'set')).toBe(true)
    expect(wordsMatch('Runs', 'un')).toBe(false)
  })

  it('lists the project pages first, then the app pages', () => {
    const items = paletteItems('', p('a', 'Alpha'), [])
    expect(items[0]).toMatchObject({ title: 'Overview', to: '/projects/a', context: 'Alpha' })
    expect(items.map((i) => i.title)).toContain('Notes')
    // every page of the sidebar's Project section (PROJECT_PAGES in lib/paths), Knowledge included
    expect(items.filter((i) => i.context === 'Alpha').map((i) => i.title)).toEqual(['Overview', 'New Run', 'Autopilot', 'Runs', 'Chat', 'Compare', 'Findings', 'Knowledge', 'Notes', 'Report'])
    expect(items.at(-1)).toMatchObject({ title: 'Settings', to: '/settings' })
    // outside a project only the app pages
    // every page of the sidebar's Library and App sections (components/Layout.tsx)
    expect(paletteItems('', null, []).map((i) => i.to)).toEqual(['/', '/targets', '/helper-models', '/prompt-sets', '/benchmarks', '/beacon', '/settings'])
    expect(paletteItems('bench', null, []).map((i) => i.title)).toEqual(['Benchmarks'])
  })

  it('filters pages and finds other projects while typing', () => {
    const projects = [p('a', 'Alpha'), p('b', 'Bank pentest', '2026-02-01'), p('c', 'Bank review', '2026-03-01')]
    expect(paletteItems('notes', p('a', 'Alpha'), projects).map((i) => i.to)).toEqual(['/projects/a/notes'])
    expect(paletteItems('bank', p('a', 'Alpha'), projects).map((i) => i.title)).toEqual(['Bank review', 'Bank pentest'])
    expect(paletteItems('alpha', p('a', 'Alpha'), projects)).toEqual([])
  })
})
