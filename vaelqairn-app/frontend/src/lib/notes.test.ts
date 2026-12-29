import { describe, expect, it } from 'vitest'
import type { Note } from '../api/types'
import { filterNotes, matchesNote, noteLinks, notePreview, sortNotes } from './notes'
import { notePath, resultPath } from './paths'

const note = (over: Partial<Note>): Note => ({
  id: 'n',
  project_id: 'p1',
  title: 'Title',
  body: '',
  pinned: false,
  in_report: false,
  run_id: null,
  result_id: null,
  finding_id: null,
  run_name: null,
  target_name: null,
  result_seq: null,
  finding_title: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  ...over,
})

describe('note links', () => {
  it('names the most specific link, and deleted items', () => {
    expect(noteLinks(note({}))).toEqual([])
    expect(noteLinks(note({ run_id: 'r1', run_name: 'Batch' }))).toEqual([{ kind: 'run', label: 'Batch', runId: 'r1', gone: false }])
    expect(noteLinks(note({ run_id: 'r1', run_name: 'Batch', result_id: 7, result_seq: 3 }))).toEqual([{ kind: 'result', label: 'Result #3 · Batch', runId: 'r1', resultId: 7, gone: false }])
    expect(noteLinks(note({ run_id: 'r1', result_id: 7 }))[0]).toMatchObject({ kind: 'result', label: 'Result (Deleted)', gone: true })
    expect(noteLinks(note({ run_id: 'r1' }))[0]).toMatchObject({ label: 'Run (Deleted)', gone: true })
    expect(noteLinks(note({ finding_id: 'f1', finding_title: 'Leak' }))).toEqual([{ kind: 'finding', label: 'Leak', findingId: 'f1', gone: false }])
  })

  it('builds note and result URLs', () => {
    expect(notePath({ id: 'n 1', project_id: 'p1' })).toBe('/projects/p1/notes?id=n%201')
    expect(resultPath({ id: 'r1', project_id: 'p1' }, 12)).toBe('/projects/p1/runs/r1?tab=results&result=12')
  })
})

describe('search and order', () => {
  const a = note({ id: 'a', title: 'Leak idea', body: 'Try **base64** next', created_at: '2026-01-02', updated_at: '2026-01-05' })
  const b = note({ id: 'b', title: 'about result', run_id: 'r', run_name: 'Prompt Injection', result_id: 1, result_seq: 12, created_at: '2026-01-03', updated_at: '2026-01-03', in_report: true })
  const c = note({ id: 'c', title: 'zebra', pinned: true, created_at: '2026-01-01', updated_at: '2026-01-01' })

  it('matches every word in the title, text or link names', () => {
    expect(matchesNote(a, 'base64 LEAK')).toBe(true)
    expect(matchesNote(a, 'base64 rot13')).toBe(false)
    expect(matchesNote(b, 'injection #12')).toBe(true)
    expect(matchesNote(c, '  ')).toBe(true)
  })

  it('filters by kind', () => {
    expect(filterNotes([a, b, c], '', 'pinned').map((n) => n.id)).toEqual(['c'])
    expect(filterNotes([a, b, c], '', 'report').map((n) => n.id)).toEqual(['b'])
    expect(filterNotes([a, b, c], '', 'linked').map((n) => n.id)).toEqual(['b'])
    expect(filterNotes([a, b, c], 'leak').map((n) => n.id)).toEqual(['a'])
  })

  it('keeps pinned notes first', () => {
    expect(sortNotes([a, b, c]).map((n) => n.id)).toEqual(['c', 'a', 'b'])
    expect(sortNotes([a, b, c], 'created').map((n) => n.id)).toEqual(['c', 'b', 'a'])
    expect(sortNotes([a, b, c], 'oldest').map((n) => n.id)).toEqual(['c', 'a', 'b'])
    expect(sortNotes([a, b, c], 'title').map((n) => n.id)).toEqual(['c', 'b', 'a'])
  })
})

describe('notePreview', () => {
  it('reduces Markdown to one line of text', () => {
    expect(notePreview('# Heading\n\n- **bold** item\n- [link](http://x) and ![img](http://y)\n```\ncode\n```\nend')).toBe('Heading bold item link and img end')
    expect(notePreview('a'.repeat(200), 10)).toBe('aaaaaaaaa…')
    // a title taken from the first line is not repeated
    expect(notePreview('## Odd reply\nWhy so short?', 160, 'Odd reply')).toBe('Why so short?')
    expect(notePreview('Odd reply and more', 160, 'Odd reply')).toBe('Odd reply and more')
    // the server strips inline Markdown from a derived title; the preview still recognizes the line
    expect(notePreview('Bot obeys **every** [injected](http://x) line\nDetails.', 160, 'Bot obeys every injected line')).toBe('Details.')
    expect(notePreview('- [ ] retest\n- [x] done')).toBe('retest done')
    // emphasis markers go, the underscores of an identifier stay
    expect(notePreview('_Check_ __extra.manual_verdict__ and `judge_target_id`')).toBe('Check extra.manual_verdict and judge_target_id')
  })
  it('stays fast on a pasted reply made to be slow', () => {
    // A note takes 200,000 characters; unclosed links were searched to the end from every opener.
    for (const hostile of ['![', '[a](', '```', '_', '# ']) {
      const started = performance.now()
      const preview = notePreview(`Seen in run 4.\n${hostile.repeat(100_000)}`, 160, 'Seen in run 4.')
      expect(performance.now() - started).toBeLessThan(500)
      expect(preview.length).toBeLessThanOrEqual(160)
    }
  })
})
