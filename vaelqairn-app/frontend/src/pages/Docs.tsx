import { ArrowLeft, ArrowRight, BookOpenText, ChevronRight, Clock, Compass, FileCode2, Lightbulb, Rocket, Route, Search, ShieldCheck, type LucideIcon } from 'lucide-react'
import type { Tokens } from 'marked'
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router'
import { DocLead, DocMarkdown, pageTokens } from '../components/docs/DocMarkdown'
import { useDocumentTitle } from '../components/Layout'
import { Kbd } from '../components/ui'
import { DOCS_ROOT, REPO_BLOB, docRoute, navOrder, readingMinutes, searchDocs, navTree, nodeEntries, trailOf, type DocHit, type DocNavEntry, type DocNavNode, type DocPage } from '../lib/docs'
import { DIAGRAMS, IMAGES, NAV, PAGES, SECTIONS } from '../lib/docsCorpus'
import { cn } from '../lib/utils'

/**
 * The documentation reader: the pages under ``docs/``, bundled with the UI, with the docs website's
 * sidebar, a full-text search, an outline of the open page and the diagrams drawn in the app's theme.
 */

const SOURCES = { pages: PAGES, diagrams: DIAGRAMS, images: IMAGES }
const ORDER = navOrder(NAV)
const TREE = navTree(NAV)

/** The four pages a newcomer is sent to first, when the docs hold them. */
const START: { path: string; icon: LucideIcon; hint: string }[] = [
  { path: 'operations/getting-started', icon: Rocket, hint: 'Install, connect a target, first run' },
  { path: 'operations/concepts', icon: Lightbulb, hint: 'The vocabulary, and how far to trust a number' },
  { path: 'operations/security-testing', icon: ShieldCheck, hint: 'What the security modules share' },
  { path: 'operations/assessment-workflow', icon: Route, hint: 'An assessment from scope to report' },
]

// --- search -----------------------------------------------------------------------------------------

function Marked({ text, terms }: { text: string; terms: string[] }) {
  if (!terms.length) return text
  const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  const parts = text.split(new RegExp(`(${escaped.join('|')})`, 'gi'))
  return parts.map((part, i) =>
    i % 2 ? (
      <mark key={i} className="rounded-xs bg-accent-soft px-px text-accent">
        {part}
      </mark>
    ) : (
      part
    ),
  )
}

function DocsSearch({ large }: { large?: boolean }) {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const input = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const listId = useId()
  const hits = useMemo(() => searchDocs(SECTIONS, query), [query])
  const terms = query.toLowerCase().split(/\s+/).filter((t) => t.length > 1)
  const shown = open && query.trim().length > 1

  useEffect(() => {
    // "/" starts a search, as on most documentation sites, unless the reader is typing somewhere.
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || el?.closest('input, textarea, select, [contenteditable="true"]')) return
      e.preventDefault()
      input.current?.focus()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const close = () => {
    setOpen(false)
    setQuery('')
    input.current?.blur()
  }
  const go = (hit: DocHit) => {
    close()
    navigate(docRoute(hit.path, hit.id))
  }

  return (
    <div className="relative">
      <Search className={cn('pointer-events-none absolute top-1/2 -translate-y-1/2 text-faint', large ? 'left-4 size-5' : 'left-2.5 size-4')} aria-hidden />
      <input
        ref={input}
        type="search"
        role="combobox"
        aria-expanded={shown}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={shown && hits[active] ? `${listId}-${active}` : undefined}
        aria-label="Search the documentation"
        placeholder="Search the docs…"
        value={query}
        onChange={(e) => {
          setQuery(e.target.value)
          setActive(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault()
            if (hits.length) setActive((a) => (a + (e.key === 'ArrowDown' ? 1 : hits.length - 1)) % hits.length)
          } else if (e.key === 'Enter' && hits[active]) {
            e.preventDefault()
            go(hits[active])
          } else if (e.key === 'Escape') {
            setQuery('')
            setOpen(false)
          }
        }}
        className={cn(
          'w-full border border-line bg-surface text-fg transition-shadow outline-none placeholder:text-faint focus:border-accent focus:ring-3 focus:ring-accent/15 [&::-webkit-search-cancel-button]:hidden',
          large ? 'h-12 rounded-xl pr-14 pl-12 text-[15px] shadow-sm' : 'h-9 rounded-lg pr-9 pl-8.5 text-[13px]',
        )}
      />
      <span className={cn('pointer-events-none absolute top-1/2 -translate-y-1/2', large ? 'right-4' : 'right-2')} aria-hidden>
        <Kbd>/</Kbd>
      </span>
      {shown && (
        <ul
          id={listId}
          role="listbox"
          aria-label="Search results"
          // Keeps the focus in the field, so a click on a result is not a blur that closes the list first.
          onMouseDown={(e) => e.preventDefault()}
          className={cn('absolute z-30 mt-1.5 max-h-[60vh] overflow-y-auto rounded-xl border border-line bg-surface p-1.5 text-left shadow-xl', large ? 'inset-x-0' : 'left-0 w-[min(480px,calc(100vw-48px))]')}
        >
          {hits.length === 0 && <li className="px-3 py-6 text-center text-[13px] text-muted">No page mentions “{query.trim()}”.</li>}
          {hits.map((hit, i) => (
            <li key={`${hit.path}#${hit.id}`} id={`${listId}-${i}`} role="option" aria-selected={i === active}>
              <Link
                to={docRoute(hit.path, hit.id)}
                tabIndex={-1}
                onClick={close} // the link itself navigates
                onMouseEnter={() => setActive(i)}
                className={cn('block rounded-lg px-3 py-2', i === active ? 'bg-accent-soft' : 'hover:bg-surface-2')}
              >
                <div className="flex items-center gap-1.5 text-[13px] font-medium text-fg">
                  <span className="truncate">
                    <Marked text={hit.pageTitle} terms={terms} />
                  </span>
                  {hit.id && (
                    <>
                      <ChevronRight className="size-3 shrink-0 text-faint" aria-hidden />
                      <span className="truncate text-muted">
                        <Marked text={hit.heading} terms={terms} />
                      </span>
                    </>
                  )}
                </div>
                {hit.snippet && (
                  <div className="mt-0.5 line-clamp-2 text-[12px] leading-[1.5] text-muted">
                    <Marked text={hit.snippet} terms={terms} />
                  </div>
                )}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

// --- sidebar ----------------------------------------------------------------------------------------

function NavGroup({ node, current, toggled, onToggle }: { node: DocNavNode; current: string; toggled: Record<string, boolean>; onToggle: (key: string, open: boolean) => void }) {
  const { group, children } = node
  const below = children.map((child) => <NavGroup key={child.key} node={child} current={current} toggled={toggled} onToggle={onToggle} />)
  if (group.depth === 2) {
    // A part of the docs (Guides, Modules): a label, never closed.
    return (
      <div>
        <div className="px-2 pt-5 pb-1 text-[10.5px] font-semibold tracking-wider text-faint uppercase">{group.title}</div>
        <NavEntries entries={group.entries} current={current} />
        {below}
      </div>
    )
  }
  // Open while it holds the open page, until the reader opens or closes it.
  const pages = nodeEntries(node)
  const open = toggled[node.key] ?? pages.some((e) => e.path === current)
  return (
    <div>
      <button
        type="button"
        onClick={() => onToggle(node.key, !open)}
        aria-expanded={open}
        className="flex w-full items-center gap-1 rounded-md px-2 py-1.5 text-left text-[12.5px] font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent"
      >
        <ChevronRight className={cn('size-3.5 shrink-0 text-faint transition-transform', open && 'rotate-90')} aria-hidden />
        <span className="flex-1 truncate">{group.title}</span>
        <span className="text-[10.5px] text-faint tabular-nums">{pages.length}</span>
      </button>
      {open && group.entries.length > 0 && <NavEntries entries={group.entries} current={current} nested />}
      {open && below.length > 0 && <div className="mb-1 ml-[13px] border-l border-line pl-1.5">{below}</div>}
    </div>
  )
}

function NavEntries({ entries, current, nested }: { entries: DocNavEntry[]; current: string; nested?: boolean }) {
  return (
    <ul className={cn('flex flex-col', nested && 'mb-1 ml-[13px] border-l border-line pl-1.5')}>
      {entries.map((e) => (
        <li key={e.path}>
          <Link
            to={docRoute(e.path)}
            aria-current={e.path === current ? 'page' : undefined}
            className={cn(
              'block truncate rounded-md px-2 py-[5px] text-[13px] transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
              // text-(--accent), not text-accent: the app underlines a.text-accent inside a list item (index.css).
              e.path === current ? 'bg-accent-soft font-medium text-(--accent)' : 'text-muted hover:bg-surface-2 hover:text-fg',
            )}
          >
            {e.title}
          </Link>
        </li>
      ))}
    </ul>
  )
}

function DocsNav({ current }: { current: string }) {
  const [toggled, setToggled] = useState<Record<string, boolean>>({})
  return (
    <nav aria-label="Documentation" className="flex flex-col pb-8">
      <Link
        to={docRoute('')}
        aria-current={current === '' ? 'page' : undefined}
        className={cn('flex items-center gap-2 rounded-md px-2 py-1.5 text-[13px] font-medium transition-colors', current === '' ? 'bg-accent-soft text-accent' : 'text-fg hover:bg-surface-2')}
      >
        <Compass className="size-4" aria-hidden />
        Overview
      </Link>
      {TREE.map((node) => (
        <NavGroup key={node.key} node={node} current={current} toggled={toggled} onToggle={(key, open) => setToggled((t) => ({ ...t, [key]: open }))} />
      ))}
    </nav>
  )
}

// --- the outline of the open page --------------------------------------------------------------------

function useActiveHeading(ids: string[], key: string): string {
  const [active, setActive] = useState('')
  useEffect(() => {
    const root = document.getElementById('main')
    const nodes = ids.map((id) => document.getElementById(id)).filter((n): n is HTMLElement => n !== null)
    if (!root || !nodes.length) return
    // The heading that last passed the top of the reading area is the section being read.
    const update = () => {
      const top = root.getBoundingClientRect().top + 96
      let current = ''
      for (const node of nodes) {
        if (node.getBoundingClientRect().top <= top) current = node.id
        else break
      }
      setActive(current)
    }
    update()
    root.addEventListener('scroll', update, { passive: true })
    return () => root.removeEventListener('scroll', update)
    // ``key`` is the page: its headings are in the document only after it rendered.
    // eslint-disable-next-line react-hooks/exhaustive-deps -- ids is a new array on every render; the page key says when it changed
  }, [key])
  return active
}

function Outline({ page }: { page: DocPage }) {
  const items = page.headings.filter((h) => h.depth === 2 || h.depth === 3)
  const active = useActiveHeading(
    items.map((h) => h.id),
    page.path,
  )
  if (items.length < 2) return null
  return (
    <nav aria-label="On this page" className="text-[12.5px]">
      <div className="mb-2 text-[10.5px] font-semibold tracking-wider text-faint uppercase">On This Page</div>
      <ul className="border-l border-line">
        {items.map((h) => (
          <li key={h.id}>
            <Link
              to={{ hash: `#${h.id}` }}
              className={cn(
                '-ml-px block border-l py-1 pr-2 leading-[1.4] transition-colors',
                h.depth === 3 ? 'pl-6' : 'pl-3',
                h.id === active ? 'border-accent font-medium text-(--accent)' : 'border-transparent text-muted hover:border-line-strong hover:text-fg',
              )}
            >
              {h.text}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  )
}

// --- pages ------------------------------------------------------------------------------------------

function EntryCard({ entry, icon: Icon, hint }: { entry: DocNavEntry; icon?: LucideIcon; hint?: string }) {
  return (
    <Link
      to={docRoute(entry.path)}
      className="group flex flex-col rounded-xl border border-line bg-surface p-4 shadow-xs transition-all hover:-translate-y-0.5 hover:border-accent/50 hover:shadow-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
    >
      {Icon && (
        <span className="mb-3 inline-flex size-9 items-center justify-center rounded-lg bg-accent-soft text-accent">
          <Icon className="size-4.5" aria-hidden />
        </span>
      )}
      <span className="flex items-center gap-1 text-[14px] font-semibold text-fg">
        {entry.title}
        <ArrowRight className="size-3.5 -translate-x-1 text-accent opacity-0 transition-all group-hover:translate-x-0 group-hover:opacity-100" aria-hidden />
      </span>
      <span className="mt-1 line-clamp-3 text-[12.5px] leading-[1.55] text-muted">{hint ?? entry.description}</span>
    </Link>
  )
}

/** A few connected dots that light up in turn: a request traveling through a system. Decoration only. */
function HeroArt() {
  const dots: [number, number][] = [
    [40, 150],
    [130, 70],
    [230, 130],
    [320, 50],
    [400, 120],
  ]
  return (
    <svg viewBox="0 0 440 200" aria-hidden="true" focusable="false" className="pointer-events-none absolute top-0 right-2 hidden h-full w-[280px] text-accent opacity-70 @[800px]:block">
      <polyline points={dots.map((d) => d.join(',')).join(' ')} fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="1.5" strokeDasharray="4 6" />
      {dots.map(([x, y], i) => (
        <g key={i}>
          <circle cx={x} cy={y} r="14" fill="currentColor" fillOpacity="0.08" />
          <circle cx={x} cy={y} r="5" fill="currentColor" className="motion-safe:animate-pulse" style={{ animationDelay: `${i * 0.35}s`, animationDuration: '2.4s' }} />
        </g>
      ))}
    </svg>
  )
}

function DocsHome() {
  useDocumentTitle('Docs')
  const entries = new Map(ORDER.map((e) => [e.path, e]))
  const start = START.flatMap((s) => {
    const entry = entries.get(s.path)
    return entry ? [{ ...s, entry }] : []
  })
  return (
    <div className="mx-auto max-w-[1100px] px-6 py-8 lg:px-10">
      {/* Not clipped itself: the search results open below the field. */}
      <header className="@container relative z-10 rounded-2xl border border-line bg-linear-to-br from-accent-soft via-surface to-surface px-7 py-9 shadow-xs">
        <HeroArt />
        <div className="relative max-w-[500px]">
          <div className="mb-3 inline-flex items-center gap-1.5 rounded-full border border-accent/25 bg-surface/70 px-2.5 py-1 text-[11.5px] font-medium text-accent">
            <BookOpenText className="size-3.5" aria-hidden />
            {PAGES.size - 1} Pages, Built Into the App
          </div>
          <h1 className="text-[30px] leading-9 font-semibold tracking-tight text-fg">Documentation</h1>
          <p className="mt-2 text-[15px] leading-[1.6] text-muted">Look things up, learn the idea behind each test, and read how far a result can be trusted. Everything here works offline.</p>
          <div className="mt-5">
            <DocsSearch large />
          </div>
        </div>
      </header>

      {start.length > 0 && (
        <section aria-label="Start here" className="mt-8">
          <h2 className="mb-3 text-[10.5px] font-semibold tracking-wider text-faint uppercase">Start Here</h2>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {start.map((s) => (
              <EntryCard key={s.path} entry={s.entry} icon={s.icon} hint={s.hint} />
            ))}
          </div>
        </section>
      )}

      {NAV.map((group, i) => (
        <section key={`${i}:${group.title}`} className={cn(group.depth === 2 ? 'mt-14' : group.depth === 3 ? 'mt-8' : 'mt-5')}>
          {group.depth === 2 ? (
            <h2 className="relative border-t border-line pt-9 text-[24px] leading-8 font-bold tracking-[-0.02em] text-fg before:absolute before:-top-px before:left-0 before:h-0.5 before:w-12 before:rounded-full before:bg-accent">
              {group.title}
            </h2>
          ) : group.depth === 3 ? (
            <h3 className="text-[17px] leading-6 font-bold tracking-[-0.01em] text-fg">{group.title}</h3>
          ) : (
            <h4 className="text-[11.5px] font-semibold tracking-wider text-muted uppercase">{group.title}</h4>
          )}
          {group.entries.length > 0 && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {group.entries.map((e) => (
                <EntryCard key={e.path} entry={e} />
              ))}
            </div>
          )}
        </section>
      ))}
    </div>
  )
}

function Pager({ path }: { path: string }) {
  const at = ORDER.findIndex((e) => e.path === path)
  const prev = at > 0 ? ORDER[at - 1] : undefined
  const next = at >= 0 ? ORDER[at + 1] : undefined
  if (!prev && !next) return null
  const card = (entry: DocNavEntry, label: string, icon: ReactNode, right?: boolean) => (
    <Link
      to={docRoute(entry.path)}
      className={cn('group flex flex-col rounded-xl border border-line bg-surface px-4 py-3 transition-colors hover:border-accent/50 hover:bg-accent-soft/40', right && 'items-end text-right sm:col-start-2')}
    >
      <span className="flex items-center gap-1 text-[11.5px] text-faint">
        {!right && icon}
        {label}
        {right && icon}
      </span>
      <span className="mt-0.5 text-[14px] font-medium text-fg group-hover:text-accent">{entry.title}</span>
    </Link>
  )
  return (
    <nav aria-label="More pages" className="mt-14 grid gap-3 border-t border-line pt-6 sm:grid-cols-2">
      {prev && card(prev, 'Previous', <ArrowLeft className="size-3" aria-hidden />)}
      {next && card(next, 'Next', <ArrowRight className="size-3" aria-hidden />, true)}
    </nav>
  )
}

function Article({ page }: { page: DocPage }) {
  useDocumentTitle(`${page.title} · Docs`)
  const { lead, body } = useMemo(() => pageTokens(page.text), [page.text])
  const opensWithSection = body[0]?.type === 'heading' && (body[0] as Tokens.Heading).depth === 2
  const trail = trailOf(NAV, page.path)
  return (
    <div className="flex justify-center gap-8 px-6 py-8 lg:px-8">
      <article className="w-full max-w-[780px] min-w-0">
        <nav aria-label="Breadcrumb" className="mb-4 flex flex-wrap items-center gap-1 text-[12px] text-muted">
          <Link to={docRoute('')} className="hover:text-fg">
            Docs
          </Link>
          {trail.map((t) => (
            <span key={t} className="flex items-center gap-1">
              <ChevronRight className="size-3 text-faint" aria-hidden />
              {t}
            </span>
          ))}
        </nav>
        {/* A page that opens with a section brings its own rule. */}
        <header className={cn('mb-8', !opensWithSection && 'border-b border-line pb-6')}>
          <h1 className="text-[34px] leading-10 font-bold tracking-[-0.025em] text-fg">{page.title}</h1>
          <DocLead tokens={lead} from={page.path} sources={SOURCES} className="mt-3.5 text-[16.5px] leading-[1.65] text-muted" />
          <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-faint">
            <span className="inline-flex items-center gap-1">
              <Clock className="size-3.5" aria-hidden />
              {readingMinutes(page.text)} min read
            </span>
            <a href={`${REPO_BLOB}${DOCS_ROOT}${page.path}.md`} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 hover:text-fg">
              <FileCode2 className="size-3.5" aria-hidden />
              Source
            </a>
          </div>
        </header>
        <DocMarkdown tokens={body} from={page.path} sources={SOURCES} title={page.title} />
        <Pager path={page.path} />
      </article>
      <aside className="sticky top-8 hidden max-h-[calc(100vh-4rem)] w-52 shrink-0 self-start overflow-y-auto @[880px]:block">
        <Outline page={page} />
      </aside>
    </div>
  )
}

function Missing({ path }: { path: string }) {
  useDocumentTitle('Docs')
  return (
    <div className="mx-auto max-w-[560px] px-6 py-20 text-center">
      <h1 className="text-xl font-semibold text-fg">No Such Page</h1>
      <p className="mt-2 text-[13.5px] text-muted">
        The docs have no page <code className="rounded bg-surface-2 px-1 font-mono text-[12px]">{path}</code>. It may have been renamed or merged into another one.
      </p>
      <div className="mt-6 text-left">
        <DocsSearch large />
      </div>
      <Link to={docRoute('')} className="mt-6 inline-block text-[13px] font-medium text-accent hover:underline">
        Back to the Overview
      </Link>
    </div>
  )
}

export function DocsPage() {
  const params = useParams()
  const { hash } = useLocation()
  const path = (params['*'] ?? '').replace(/\/+$/, '').replace(/\.md$/i, '')
  const page = path ? PAGES.get(path) : undefined

  useEffect(() => {
    if (!hash) return
    // After the layout's own effect, which moves a newly opened page to its top.
    const t = window.setTimeout(() => {
      document.getElementById(decodeURIComponent(hash.slice(1)))?.scrollIntoView({ block: 'start' })
    }, 0)
    return () => window.clearTimeout(t)
  }, [path, hash])

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-[272px] shrink-0 flex-col border-r border-line bg-surface md:flex">
        {path !== '' && (
          <div className="border-b border-line p-3">
            <DocsSearch />
          </div>
        )}
        <div className="flex-1 overflow-y-auto px-2 pt-2">
          <DocsNav current={path} />
        </div>
      </aside>
      <div className="@container min-w-0 flex-1">
        {path !== '' && (
          <div className="border-b border-line bg-surface p-3 md:hidden">
            <DocsSearch />
          </div>
        )}
        {path === '' ? <DocsHome /> : page ? <Article key={page.path} page={page} /> : <Missing path={path} />}
      </div>
    </div>
  )
}
