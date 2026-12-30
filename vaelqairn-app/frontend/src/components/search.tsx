import * as RDialog from '@radix-ui/react-dialog'
import { skipToken, useQuery } from '@tanstack/react-query'
import { ArrowRight, BookOpen, CornerDownLeft, FileText, FolderKanban, Link2, NotebookPen, Search, ShieldAlert, Table2 } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { Project, SearchHit } from '../api/types'
import { findingPath, notePath, projectPath, resultPath, runPath } from '../lib/paths'
import { paletteItems, type PaletteItem } from '../lib/palette'
import { useOnChange, useResetOnOpen } from '../lib/useOnChange'
import { cn } from '../lib/utils'
import { Kbd, Spinner, useReturnFocus } from './ui'

const KIND_ICON: Record<SearchHit['kind'] | 'page' | 'project', ReactNode> = {
  run: <Table2 className="size-3.5" />,
  result: <Link2 className="size-3.5" />,
  finding: <ShieldAlert className="size-3.5" />,
  note: <NotebookPen className="size-3.5" />,
  knowledge: <BookOpen className="size-3.5" />,
  page: <ArrowRight className="size-3.5" />,
  project: <FolderKanban className="size-3.5" />,
}
const GROUP_LABEL: Record<string, string> = { page: 'Go To', project: 'Projects', run: 'Runs', result: 'Results', finding: 'Findings', note: 'Notes', knowledge: 'Knowledge' }

/** Where a search hit opens. */
function hitPath(hit: SearchHit, projectId: string): string {
  if (hit.kind === 'run') return runPath({ id: hit.id, module: hit.module ?? '', project_id: projectId })
  if (hit.kind === 'result') return resultPath({ id: hit.run_id ?? '', project_id: projectId }, hit.id)
  if (hit.kind === 'finding') return findingPath({ id: hit.id, project_id: projectId })
  if (hit.kind === 'knowledge') return projectPath(projectId, 'knowledge')
  return notePath({ id: hit.id, project_id: projectId })
}

/**
 * Ctrl+K (⌘K): jump to a page, or search the current project's runs, results, findings and notes.
 * ``open`` is controlled so the sidebar's Search button can open it too.
 */
export function SearchPalette({ open, onOpenChange, project, projects }: { open: boolean; onOpenChange: (v: boolean) => void; project: Project | null; projects: Project[] }) {
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [debounced, setDebounced] = useState('')
  const [active, setActive] = useState(0)
  const listRef = useRef<HTMLDivElement>(null)
  const returnFocus = useReturnFocus(open)
  const went = useRef(false)
  useResetOnOpen(open, () => {
    setText('')
    setDebounced('')
    setActive(0)
  })
  useEffect(() => {
    const t = setTimeout(() => setDebounced(text.trim()), 200)
    return () => clearTimeout(t)
  }, [text])
  const searching = !!project && debounced.length >= 2
  const { data, isFetching, error } = useQuery({
    queryKey: keys.projectSearch(project?.id, debounced),
    queryFn: open && searching && project ? () => api.projects.search(project.id, debounced) : skipToken,
  })
  const items: PaletteItem[] = useMemo(() => {
    const nav = paletteItems(text, project, projects)
    const hits = searching ? (data?.hits ?? []) : []
    const found: PaletteItem[] = project
      ? hits.map((h) => ({ key: `${h.kind}:${h.id}`, group: h.kind, title: h.title, context: h.context, snippet: h.snippet, to: hitPath(h, project.id) }))
      : []
    return [...nav, ...found]
  }, [text, project, projects, searching, data])
  useOnChange(text, () => setActive(0))
  useOnChange(data, () => setActive(0))
  useEffect(() => {
    listRef.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' })
  }, [active])
  const go = (item: PaletteItem | undefined) => {
    if (!item) return
    went.current = true
    onOpenChange(false)
    navigate(item.to)
  }
  const onKey = (e: ReactKeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActive((i) => Math.min(items.length - 1, i + 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActive((i) => Math.max(0, i - 1))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      go(items[active])
    }
  }
  let lastGroup = ''
  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[1px]" />
        <RDialog.Content
          aria-describedby={undefined}
          // Closed without a choice, focus goes back where it was; after a jump it goes to the new page.
          onCloseAutoFocus={(e) => {
            if (!went.current) {
              returnFocus(e)
              return
            }
            went.current = false
            e.preventDefault()
            document.getElementById('main')?.focus({ preventScroll: true })
          }}
          className="fixed top-[12vh] left-1/2 z-50 flex max-h-[70vh] w-[calc(100vw-32px)] max-w-2xl -translate-x-1/2 flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl focus:outline-none">
          <RDialog.Title className="sr-only">Search and Go To</RDialog.Title>
          <div className="flex items-center gap-2 border-b border-line px-4">
            <Search className="size-4 shrink-0 text-faint" />
            <input
              name="search"
              autoFocus
              value={text}
              onChange={(e) => setText(e.target.value)}
              onKeyDown={onKey}
              placeholder={project ? `Search “${project.name}”, or type a page name…` : 'Type a page or project name…'}
              aria-label="Search"
              aria-controls="vq-palette-list"
              aria-activedescendant={items[active] ? `vq-palette-${active}` : undefined}
              role="combobox"
              aria-expanded="true"
              className="h-12 min-w-0 flex-1 bg-transparent text-[14px] text-fg placeholder:text-faint focus:outline-none"
            />
            {isFetching && <Spinner />}
            <Kbd>Esc</Kbd>
          </div>
          <div ref={listRef} id="vq-palette-list" role="listbox" aria-label="Results" className="min-h-0 flex-1 overflow-y-auto p-1.5">
            {items.map((item, i) => {
              const heading = item.group !== lastGroup ? GROUP_LABEL[item.group] : null
              lastGroup = item.group
              return (
                <div key={item.key}>
                  {heading && <div className="px-2.5 pt-2 pb-1 text-[10.5px] font-semibold tracking-wider text-faint uppercase">{heading}</div>}
                  {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus -- focus stays in the search input (aria-activedescendant), which handles the keys */}
                  <div
                    id={`vq-palette-${i}`}
                    data-index={i}
                    role="option"
                    aria-selected={i === active}
                    onMouseMove={() => setActive(i)}
                    onClick={() => go(item)}
                    className={cn('flex cursor-pointer items-start gap-2.5 rounded-md px-2.5 py-1.5', i === active ? 'bg-accent-soft' : 'hover:bg-surface-2')}
                  >
                    <span className={cn('mt-0.5 shrink-0', i === active ? 'text-accent' : 'text-muted')}>{KIND_ICON[item.group as keyof typeof KIND_ICON] ?? <FileText className="size-3.5" />}</span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-baseline gap-2">
                        <span className="truncate text-[13px] font-medium">{item.title}</span>
                        {item.context && <span className="truncate text-[11.5px] text-muted">{item.context}</span>}
                      </span>
                      {item.snippet && <span className="line-clamp-2 text-xs text-muted">{item.snippet}</span>}
                    </span>
                    {i === active && <CornerDownLeft className="mt-1 size-3 shrink-0 text-faint" aria-hidden />}
                  </div>
                </div>
              )
            })}
            {items.length === 0 && (
              <p className="px-3 py-6 text-center text-[13px] text-muted">
                {!project ? 'Open a project to search its runs, results, findings, notes and knowledge.' : searching ? (isFetching ? 'Searching…' : error ? error.message : `Nothing matches “${debounced}”.`) : 'Type at least two characters.'}
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-2 text-[11px] text-muted">
            <span>
              <Kbd>↑</Kbd> <Kbd>↓</Kbd> to move
            </span>
            <span>
              <Kbd>Enter</Kbd> to open
            </span>
            {project && <span className="ml-auto">Searches runs, results (inputs, outputs, annotations), findings, notes and knowledge.</span>}
          </div>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  )
}
