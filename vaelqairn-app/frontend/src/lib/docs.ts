/**
 * The in-app documentation reader's pure parts: the page index built from the Markdown files, the sidebar
 * read from ``docs/README.md``, link resolution between pages, and the full-text search.
 *
 * A page's **path** is its file below ``docs/`` without ``.md`` (``modules/jailbreak``); the index
 * (``README.md``) has the empty path. The sidebar follows the docs website's rule (``docs/generator``):
 * the headings of ``docs/README.md`` are groups, the pages linked in its tables and lists are the entries.
 */

export interface DocHeading {
  depth: number
  text: string
  id: string
}

export interface DocPage {
  path: string
  /** The folder of the page's file below ``docs/`` (``modules``; empty for the index). */
  dir: string
  title: string
  /** The italic one-line summary under a module page's title, else the first paragraph. */
  summary: string
  text: string
  headings: DocHeading[]
}

export interface DocNavEntry {
  path: string
  title: string
  description: string
}

export interface DocNavGroup {
  title: string
  /** 2 for a top group (Guides, Modules), 3 and 4 for the groups below it. */
  depth: number
  entries: DocNavEntry[]
}

export type DocLink =
  | { kind: 'doc'; path: string; hash: string }
  | { kind: 'anchor'; hash: string }
  | { kind: 'external'; href: string }
  /** A file of the repository that is not part of the bundled docs (source code, the other project). */
  | { kind: 'repo'; href: string; file: string }

/** Where the repository's files can be read online (``[project.urls]`` in pyproject.toml). */
export const REPO_BLOB = 'https://github.com/IngoKl/vaelqairn/blob/main/'
/** The folder of the bundled docs inside the repository. */
export const DOCS_ROOT = 'vaelqairn-app/docs/'
/** Where the reader lives in the app. Not ``/docs``: the server answers that with the API reference. */
export const DOCS_ROUTE = '/handbook'

/** GitHub's heading anchors, as the docs website builds them: lower case, punctuation dropped, each
 * space a hyphen. */
export function slugify(text: string): string {
  return text
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}_\- ]/gu, '')
    .replace(/ /g, '-')
}

/** Markdown inline markup removed: what a heading or a table cell says as plain text. */
export function plainText(md: string): string {
  return md
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/(\*\*|__)(.*?)\1/g, '$2')
    .replace(/(^|[\s(])[*_]([^*_\n]+)[*_](?=[\s).,;:!?]|$)/g, '$1$2')
    .replace(/\\([\\`*_{}[\]()#+\-.!|])/g, '$1')
    .trim()
}

/** The lines of ``text`` outside fenced code blocks, with their line numbers. */
function proseLines(text: string): { line: string; index: number }[] {
  const out: { line: string; index: number }[] = []
  let fence = ''
  text.split(/\r?\n/).forEach((line, index) => {
    const m = /^\s*(`{3,}|~{3,})/.exec(line)
    if (m) {
      if (!fence) fence = m[1][0]
      else if (m[1].startsWith(fence)) fence = ''
      return
    }
    if (!fence) out.push({ line, index })
  })
  return out
}

/** The headings of a page with the ids its anchors use; a repeated heading gets ``-1``, ``-2`` … */
export function headingsOf(text: string): DocHeading[] {
  const seen = new Map<string, number>()
  const out: DocHeading[] = []
  for (const { line } of proseLines(text)) {
    const m = /^(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line)
    if (!m) continue
    const plain = plainText(m[2])
    const base = slugify(plain)
    const n = seen.get(base) ?? 0
    seen.set(base, n + 1)
    out.push({ depth: m[1].length, text: plain, id: n ? `${base}-${n}` : base })
  }
  return out
}

/** ``docs/modules/jailbreak.md`` (as the bundler names it, with any prefix) → ``modules/jailbreak``. */
export function pathOfFile(file: string): string {
  const inside = file.replace(/\\/g, '/').replace(/^.*?\/docs\//, '')
  const path = inside.replace(/\.md$/i, '')
  return /(^|\/)readme$/i.test(path) ? path.replace(/\/?readme$/i, '') : path
}

function summaryOf(text: string): string {
  const lines = proseLines(text).map((l) => l.line)
  const start = lines.findIndex((l) => /^#\s/.test(l))
  const para: string[] = []
  for (const line of lines.slice(start + 1)) {
    if (!line.trim()) {
      if (para.length) break
      continue
    }
    if (/^(#|\||[-*] |\d+\. |!\[)/.test(line)) break
    para.push(line.trim())
  }
  return plainText(para.join(' ').replace(/^\*(.*)\*$/, '$1'))
}

/** The page index from the bundled files (``file path → Markdown``). */
export function buildPages(files: Record<string, string>): Map<string, DocPage> {
  const pages = new Map<string, DocPage>()
  for (const [file, text] of Object.entries(files)) {
    const path = pathOfFile(file)
    const inside = file.replace(/\\/g, '/').replace(/^.*?\/docs\//, '')
    const dir = inside.split('/').slice(0, -1).join('/')
    const headings = headingsOf(text)
    const title = headings.find((h) => h.depth === 1)?.text ?? path.split('/').pop() ?? path
    pages.set(path, { path, dir, title, summary: summaryOf(text), text, headings })
  }
  return pages
}

const LINK = /\[([^\]]+)\]\(([^)\s]+)\)/

/** The sidebar: the groups of ``docs/README.md`` with the pages each links first in a table row or a
 * list item. A page listed twice keeps its first place. */
export function parseNav(readme: string, pages: Map<string, DocPage>): DocNavGroup[] {
  const groups: DocNavGroup[] = []
  const listed = new Set<string>()
  let current: DocNavGroup | null = null
  for (const { line } of proseLines(readme)) {
    const h = /^(#{2,4})\s+(.+?)\s*$/.exec(line)
    if (h) {
      current = { title: plainText(h[2]), depth: h[1].length, entries: [] }
      groups.push(current)
      continue
    }
    if (!current || !/^\s*(\||[-*] )/.test(line)) continue
    const m = LINK.exec(line)
    if (!m) continue
    const link = resolveLink('', m[2], pages)
    if (link.kind !== 'doc' || !link.path || listed.has(link.path)) continue
    listed.add(link.path)
    const cells = line.split('|').map((c) => c.trim())
    const description = line.trimStart().startsWith('|') ? plainText(cells[2] ?? '') : plainText(line.slice(line.indexOf(m[0]) + m[0].length).replace(/^[\s:—–-]+/, ''))
    current.entries.push({ path: link.path, title: plainText(m[1]), description })
  }
  // A heading that only holds deeper groups stays (it titles them); an empty leaf is dropped.
  return groups.filter((g, i) => g.entries.length || (groups[i + 1]?.depth ?? 0) > g.depth)
}

/** Every page of the sidebar in reading order (for Previous and Next). */
export function navOrder(groups: DocNavGroup[]): DocNavEntry[] {
  return groups.flatMap((g) => g.entries)
}

/** A sidebar group with the groups one level below it. */
export interface DocNavNode {
  key: string
  group: DocNavGroup
  children: DocNavNode[]
}

/** The sidebar's groups as a tree: every group sits inside the nearest group above it of a lower depth. */
export function navTree(groups: DocNavGroup[]): DocNavNode[] {
  const roots: DocNavNode[] = []
  const open: DocNavNode[] = []
  groups.forEach((group, i) => {
    const node: DocNavNode = { key: `${i}:${group.title}`, group, children: [] }
    while (open.length && open[open.length - 1].group.depth >= group.depth) open.pop()
    const parent = open[open.length - 1]
    if (parent) parent.children.push(node)
    else roots.push(node)
    open.push(node)
  })
  return roots
}

/** Every page of a group, those of the groups below it included. */
export function nodeEntries(node: DocNavNode): DocNavEntry[] {
  return [...node.group.entries, ...node.children.flatMap(nodeEntries)]
}

/** The titles of the groups a page sits in, outermost first (``Modules``, ``Security Testing``, ``Jailbreaks``). */
export function trailOf(groups: DocNavGroup[], path: string): string[] {
  const at = groups.findIndex((g) => g.entries.some((e) => e.path === path))
  if (at < 0) return []
  const trail = [groups[at].title]
  let depth = groups[at].depth
  for (let i = at - 1; i >= 0 && depth > 2; i--) {
    if (groups[i].depth < depth) {
      trail.unshift(groups[i].title)
      depth = groups[i].depth
    }
  }
  return trail
}

function normalize(parts: string[]): string[] | null {
  const out: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') {
      if (!out.length) return null // above the docs folder
      out.pop()
    } else out.push(part)
  }
  return out
}

/** The folder of the page's file, as path parts. */
function dirOf(from: string, pages: Map<string, DocPage>): string[] {
  const dir = pages.get(from)?.dir ?? from.split('/').slice(0, -1).join('/')
  return dir ? dir.split('/') : []
}

/** Where a link written in the page ``from`` leads. */
export function resolveLink(from: string, href: string, pages: Map<string, DocPage>): DocLink {
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) return { kind: 'external', href }
  const [file, hash = ''] = href.split('#', 2)
  if (!file) return { kind: 'anchor', hash }
  const dir = dirOf(from, pages)
  const up = [...dir, ...file.split('/')]
  const inside = normalize(up)
  if (inside) {
    const joined = inside.join('/')
    const path = pathOfFile(`/docs/${joined}`)
    if (/\.md$/i.test(joined) && pages.has(path)) return { kind: 'doc', path, hash }
    if (!/\.[a-z0-9]+$/i.test(joined) && pages.has(joined)) return { kind: 'doc', path: joined, hash }
    return { kind: 'repo', file: DOCS_ROOT + joined, href: REPO_BLOB + DOCS_ROOT + joined + (hash ? `#${hash}` : '') }
  }
  const repoFile = normalize([...DOCS_ROOT.split('/').filter(Boolean), ...up])
  const fileInRepo = repoFile ? repoFile.join('/') : file.replace(/^(\.\.\/)+/, '')
  return { kind: 'repo', file: fileInRepo, href: REPO_BLOB + fileInRepo + (hash ? `#${hash}` : '') }
}

/** The file of an image written in the page ``from``, below ``docs/`` (null: outside it). */
export function resolveAsset(from: string, src: string, pages: Map<string, DocPage>): string | null {
  if (/^[a-z][a-z0-9+.-]*:/i.test(src) || src.startsWith('//')) return null
  const dir = dirOf(from, pages)
  const inside = normalize([...dir, ...src.split('#')[0].split('/')])
  return inside ? inside.join('/') : null
}

/** The route of a page inside the app. */
export function docRoute(path: string, hash = ''): string {
  return `${DOCS_ROUTE}${path ? `/${path}` : ''}${hash ? `#${hash}` : ''}`
}

/** The docs page of a module (``system_prompt_leak`` → ``modules/system-prompt-leak``). */
export function moduleDocPath(moduleId: string): string {
  return `modules/${moduleId.replace(/_/g, '-')}`
}

/** About how long a page takes to read, in minutes (230 words a minute, at least one). */
export function readingMinutes(text: string): number {
  return Math.max(1, Math.round(text.split(/\s+/).filter(Boolean).length / 230))
}

// --- search -----------------------------------------------------------------------------------------

export interface DocSection {
  path: string
  pageTitle: string
  /** The heading the text stands under (the page title for its introduction). */
  heading: string
  id: string
  text: string
  lower: string
}

export interface DocHit {
  path: string
  pageTitle: string
  heading: string
  id: string
  snippet: string
  score: number
}

/** Every page cut at its headings: what the search looks through. */
export function buildSections(pages: Map<string, DocPage>): DocSection[] {
  const out: DocSection[] = []
  for (const page of pages.values()) {
    const ids = [...page.headings]
    let heading = page.title
    let id = ''
    let body: string[] = []
    const flush = () => {
      const text = plainText(body.join(' ').replace(/\s+/g, ' '))
      if (text || id) out.push({ path: page.path, pageTitle: page.title, heading, id, text, lower: text.toLowerCase() })
      body = []
    }
    for (const { line } of proseLines(page.text)) {
      if (/^#{1,6}\s/.test(line)) {
        const next = ids.shift()
        if (next && next.depth > 1) {
          flush()
          heading = next.text
          id = next.id
        }
        continue
      }
      if (/^\s*\|?\s*:?-{3,}/.test(line)) continue // a table's rule
      body.push(line.replace(/\|/g, ' '))
    }
    flush()
  }
  return out
}

function snippetOf(section: DocSection, terms: string[]): string {
  const at = Math.min(...terms.map((t) => section.lower.indexOf(t)).filter((i) => i >= 0), section.text.length)
  if (at >= section.text.length) return section.text.slice(0, 160)
  const start = Math.max(0, at - 60)
  const cut = section.text.slice(start, start + 200)
  return (start ? '…' : '') + cut.replace(/^\S*\s/, start ? '' : '$&') + (start + 200 < section.text.length ? '…' : '')
}

/**
 * The sections that hold every word of ``query``, best first: a word in the page title counts most, then
 * one in the section's heading, then the text. At most ``limit`` hits, no more than three per page.
 */
export function searchDocs(sections: DocSection[], query: string, limit = 12): DocHit[] {
  const terms = query.toLowerCase().split(/\s+/).filter((t) => t.length > 1)
  if (!terms.length) return []
  const hits: DocHit[] = []
  for (const s of sections) {
    const title = s.pageTitle.toLowerCase()
    const heading = s.heading.toLowerCase()
    let score = 0
    let all = true
    for (const t of terms) {
      const inTitle = title.includes(t)
      const inHeading = heading.includes(t)
      const count = s.lower.split(t).length - 1
      if (!inTitle && !inHeading && !count) {
        all = false
        break
      }
      score += (inTitle ? (s.id ? 6 : 40) : 0) + (inHeading ? 18 : 0) + Math.min(count, 6)
      if (title === t || heading === t) score += 30
    }
    if (!all) continue
    hits.push({ path: s.path, pageTitle: s.pageTitle, heading: s.heading, id: s.id, snippet: snippetOf(s, terms), score })
  }
  hits.sort((a, b) => b.score - a.score || a.pageTitle.localeCompare(b.pageTitle))
  const perPage = new Map<string, number>()
  return hits
    .filter((h) => {
      const n = perPage.get(h.path) ?? 0
      perPage.set(h.path, n + 1)
      return n < 3
    })
    .slice(0, limit)
}
