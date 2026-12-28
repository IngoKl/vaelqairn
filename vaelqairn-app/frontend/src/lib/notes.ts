/**
 * Pure helpers for the project notebook: search, order and the one-line labels of a note's link.
 * The ``oldest`` order (pinned first, then oldest first) is the one the server prints in reports.
 */
import type { Note } from '../api/types'

export type NoteSort = 'updated' | 'created' | 'oldest' | 'title'
export const NOTE_SORTS: { id: NoteSort; label: string }[] = [
  { id: 'updated', label: 'Recently Updated' },
  { id: 'created', label: 'Recently Created' },
  { id: 'oldest', label: 'Oldest First' },
  { id: 'title', label: 'Title' },
]

export type NoteFilter = 'all' | 'pinned' | 'report' | 'linked'
export const NOTE_FILTERS: { id: NoteFilter; label: string }[] = [
  { id: 'all', label: 'All Notes' },
  { id: 'pinned', label: 'Pinned' },
  { id: 'report', label: 'In Report' },
  { id: 'linked', label: 'About a Run, Result or Finding' },
]

/** What a note is about, for chips and links (``null``: a free note). ``gone``: the item was deleted. */
export type NoteLink =
  | { kind: 'result'; label: string; runId: string | null; resultId: number; gone: boolean }
  | { kind: 'run'; label: string; runId: string; gone: boolean }
  | { kind: 'finding'; label: string; findingId: string; gone: boolean }

/** The note's links: its result, else its run (the most specific one), then its finding. */
export function noteLinks(n: Note): NoteLink[] {
  const out: NoteLink[] = []
  if (n.result_id !== null) {
    const gone = n.result_seq === null
    out.push({ kind: 'result', label: gone ? 'Result (Deleted)' : `Result #${n.result_seq}${n.run_name ? ` · ${n.run_name}` : ''}`, runId: n.run_id, resultId: n.result_id, gone })
  } else if (n.run_id) {
    const gone = n.run_name === null
    out.push({ kind: 'run', label: n.run_name ?? 'Run (Deleted)', runId: n.run_id, gone })
  }
  if (n.finding_id) {
    const gone = n.finding_title === null
    out.push({ kind: 'finding', label: n.finding_title ?? 'Finding (Deleted)', findingId: n.finding_id, gone })
  }
  return out
}

/** Every word of ``query`` appears in the title, the text or a link name (case-insensitive). */
export function matchesNote(n: Note, query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return true
  const hay = [n.title, n.body, n.run_name ?? '', n.target_name ?? '', n.finding_title ?? '', n.result_seq !== null ? `#${n.result_seq}` : ''].join(' ').toLowerCase()
  return words.every((w) => hay.includes(w))
}

export function filterNotes(notes: Note[], query: string, filter: NoteFilter = 'all'): Note[] {
  return notes.filter((n) => {
    if (filter === 'pinned' && !n.pinned) return false
    if (filter === 'report' && !n.in_report) return false
    if (filter === 'linked' && !n.run_id && n.result_id === null && !n.finding_id) return false
    return matchesNote(n, query)
  })
}

/** Pinned notes first, then by ``sort`` (ties: newest first, then id, so the order is stable). */
export function sortNotes(notes: Note[], sort: NoteSort = 'updated'): Note[] {
  const by: Record<NoteSort, (a: Note, b: Note) => number> = {
    updated: (a, b) => b.updated_at.localeCompare(a.updated_at),
    created: (a, b) => b.created_at.localeCompare(a.created_at),
    oldest: (a, b) => a.created_at.localeCompare(b.created_at),
    title: (a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base', numeric: true }),
  }
  return [...notes].sort((a, b) => Number(b.pinned) - Number(a.pinned) || by[sort](a, b) || b.created_at.localeCompare(a.created_at) || a.id.localeCompare(b.id))
}

/**
 * A plain-text preview of Markdown (markers, links and images reduced to their text), on one line. A
 * first line that only repeats ``title`` (a title taken from the text) is left out.
 */
export function notePreview(body: string, max = 160, title?: string): string {
  const lines = body.split(/\r?\n/)
  const first = lines.findIndex((l) => l.trim())
  // The server derives a title the same way (notes.plain_line), so compare plain text with plain text.
  const rest = title && first >= 0 && plainMarkdown(lines[first]) === plainMarkdown(title) ? lines.slice(first + 1).join('\n') : body
  const text = plainMarkdown(rest.replace(/```[\s\S]*?(```|$)/g, ' '))
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text
}

/** How much of a text a preview or a title is made from: a note may hold a pasted reply of megabytes. */
const PLAIN_SOURCE = 4000

/**
 * Markdown as plain text on one line: block markers, emphasis, code marks; links and images keep their text.
 * Linear in its input: a link's text ends at the next bracket and its address at the next parenthesis, so a run
 * of unclosed ``![`` is not searched to its end from every one of them.
 */
function plainMarkdown(md: string): string {
  return (
    md
      .slice(0, PLAIN_SOURCE)
      .replace(/!\[([^\][\n]*)\]\([^()\n]*\)/g, '$1')
      .replace(/\[([^\][\n]*)\]\([^()\n]*\)/g, '$1')
      .replace(/^\s{0,3}(#{1,6}|>|[-*+]|\d+[.)])\s+/gm, '')
      .replace(/^\s*\[[ xX]\]\s+/gm, '')
      .replace(/[*`~]+/g, '')
      // Underscores only as emphasis markers: inside a word ("judge_target_id") they are part of the name.
      .replace(/(?<![\p{L}\p{N}])_+|_+(?![\p{L}\p{N}])/gu, '')
      .replace(/\s+/g, ' ')
      .trim()
  )
}
