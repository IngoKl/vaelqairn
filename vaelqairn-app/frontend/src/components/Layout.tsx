import { BookOpen, Bot, BrainCircuit, Check, ChevronsUpDown, FileText, FolderKanban, GitCompare, GraduationCap, Layers, LayoutDashboard, LibraryBig, ListChecks, MessageSquare, Moon, NotebookPen, Play, Plus, Radio, RotateCcw, Search, Settings, ShieldAlert, Sun, Target, TriangleExclamationPoint, type LucideIcon } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { lazy, Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { isRouteErrorResponse, Link, NavLink, Outlet, useLocation, useNavigate, useNavigationType, useRouteError } from 'react-router'
import { ApiError } from '../api/client'
import { useBeaconStatus, useMeta, useProjects } from '../api/hooks'
import type { Project } from '../api/types'
import { DOCS_ROUTE } from '../lib/docs'
import { useLastProject } from '../lib/lastProject'
import { parseProjectPath, PROJECT_PAGES, projectPath, switchProjectPath, type ProjectSection } from '../lib/paths'
import { STORAGE_KEYS } from '../lib/storageKeys'
import { cn, errorMessage, isolate } from '../lib/utils'
import { NotificationBell } from './notifications'
import { Button, EmptyState, Kbd, Loading, Menu, MenuItem, MenuLabel, MenuSeparator } from './ui'

interface NavItem { to: string; label: string; icon: LucideIcon; end?: boolean; badge?: number; live?: boolean }

/** The icon of each project page (the pages and their labels come from ``PROJECT_PAGES`` in lib/paths). */
const PROJECT_ICONS: Record<ProjectSection | '', LucideIcon> = {
  '': LayoutDashboard,
  'new-run': Play,
  autopilot: Bot,
  runs: ListChecks,
  chat: MessageSquare,
  compare: GitCompare,
  findings: ShieldAlert,
  knowledge: BookOpen,
  notes: NotebookPen,
  report: FileText,
}
const LIBRARY: NavItem[] = [
  { to: '/targets', label: 'Targets', icon: Target },
  { to: '/helper-models', label: 'Helper Models', icon: BrainCircuit },
  { to: '/prompt-sets', label: 'Prompt Sets', icon: Layers },
  { to: '/benchmarks', label: 'Benchmarks', icon: GraduationCap },
]
const APP: NavItem[] = [
  { to: '/beacon', label: 'Beacon', icon: Radio },
  { to: '/settings', label: 'Settings', icon: Settings },
  { to: DOCS_ROUTE, label: 'Docs', icon: LibraryBig },
]

/** The app's mark (same as the favicon). */
function VaelqairnMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" focusable="false" className={className}>
      <rect width="32" height="32" rx="7" fill="#4f46e5" />
      <path d="M8 9l8 15 8-15" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="16" cy="9" r="2.2" fill="#fff" />
    </svg>
  )
}

function useTheme(): [boolean, () => void] {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'))
  useEffect(() => {
    const root = document.documentElement
    root.classList.toggle('dark', dark)
    // Paper is white: a dark theme prints with the light colours.
    const light = () => root.classList.remove('dark')
    const back = () => root.classList.toggle('dark', dark)
    window.addEventListener('beforeprint', light)
    window.addEventListener('afterprint', back)
    return () => {
      window.removeEventListener('beforeprint', light)
      window.removeEventListener('afterprint', back)
    }
  }, [dark])
  return [
    dark,
    () =>
      setDark((d) => {
        try {
          localStorage.setItem(STORAGE_KEYS.theme, d ? 'light' : 'dark')
        } catch {
          /* storage unavailable */
        }
        return !d
      }),
  ]
}

const itemClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    'relative flex h-8 shrink-0 items-center justify-center gap-2.5 rounded-md px-2.5 text-[13px] font-medium transition-colors lg:justify-start',
    'focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
    isActive ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-surface-2 hover:text-fg',
  )

function NavEntry({ to, label, icon: Icon, end, badge, live }: NavItem) {
  return (
    <NavLink to={to} end={end} title={badge ? `${label} (${badge} running)` : live ? `${label} (Live)` : label} className={itemClass}>
      {/* Green in both the active and the inactive state: the listener is up. */}
      <Icon className={cn('size-4 shrink-0', live && 'text-emerald-500 dark:text-emerald-400')} />
      <span className="sr-only lg:not-sr-only lg:flex-1 lg:truncate">{label}</span>
      {live && <span className="sr-only"> (Live)</span>}
      {!!badge && (
        <>
          <span className="hidden min-w-5 items-center justify-center rounded-full bg-accent px-1.5 text-[10.5px] leading-[18px] font-semibold text-accent-fg tabular lg:inline-flex" aria-hidden="true">
            {badge}
          </span>
          <span className="absolute top-1 right-1.5 size-2 animate-soft-pulse rounded-full bg-accent lg:hidden" aria-hidden="true" />
          <span className="sr-only">({badge} running)</span>
        </>
      )}
    </NavLink>
  )
}

/** A nav section: a heading in the full sidebar, a separator in the icon rail. */
function Section({ title, children, first }: { title: string; children: ReactNode; first?: boolean }) {
  return (
    <div role="group" aria-label={title} className="flex flex-col gap-0.5">
      {!first && <div className="mx-1.5 my-1.5 h-px bg-line lg:hidden" aria-hidden="true" />}
      <div className={cn('hidden px-2.5 pb-1 text-[10.5px] font-semibold tracking-wider text-faint uppercase lg:block', first ? 'pt-1' : 'pt-3')} aria-hidden="true">
        {title}
      </div>
      {children}
    </div>
  )
}

/** Shows the current project; its menu switches projects (keeping the page), lists all, or starts a new one. */
function ProjectSwitcher({ current, projects, loading, onNew }: { current: Project | null; projects: Project[]; loading?: boolean; onNew: () => void }) {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const recent = [...projects].sort((a, b) => (b.last_activity_at ?? b.updated_at).localeCompare(a.last_activity_at ?? a.updated_at)).slice(0, 7)
  // While the list loads, no claim about it ("No Project Yet" would flash on every page load).
  const label = current?.name ?? (loading ? '…' : projects.length ? 'Choose a Project' : 'No Project Yet')
  return (
    <Menu
      align="start"
      trigger={
        <button
          type="button"
          title={current ? `Project: ${isolate(current.name)} (switch project)` : label}
          className="flex h-10 w-full items-center justify-center gap-2 rounded-md border border-line bg-surface px-2 text-left transition-colors hover:border-line-strong hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-accent lg:justify-start lg:px-2.5"
        >
          <FolderKanban className="size-4 shrink-0 text-muted" />
          <span className="hidden min-w-0 flex-1 lg:block">
            <span className="block text-[10px] leading-tight text-faint">Project</span>
            <span className={cn('block truncate text-[13px] leading-tight font-semibold', !current && 'font-medium text-muted')}>{label}</span>
          </span>
          <ChevronsUpDown className="hidden size-3.5 shrink-0 text-faint lg:block" />
        </button>
      }
    >
      {recent.length > 0 && <MenuLabel>Recent Projects</MenuLabel>}
      {recent.map((p) => (
        <MenuItem key={p.id} icon={p.id === current?.id ? <Check /> : <span className="inline-block size-3.5" />} onSelect={() => navigate(parseProjectPath(pathname) ? switchProjectPath(pathname, p.id) : projectPath(p.id))}>
          <span className="max-w-60 truncate">{p.name}</span>
          {p.running_count > 0 && <span className="ml-auto size-1.5 shrink-0 rounded-full bg-accent" title={`${p.running_count} running`} />}
        </MenuItem>
      ))}
      {recent.length > 0 && <MenuSeparator />}
      <MenuItem icon={<FolderKanban />} onSelect={() => navigate('/')}>
        All Projects
      </MenuItem>
      <MenuItem icon={<Plus />} onSelect={onNew}>
        New Project
      </MenuItem>
    </Menu>
  )
}

// Loaded the first time they open: the shell's first load doesn't need them.
const NewProjectDialog = lazy(() => import('./projects').then((m) => ({ default: m.NewProjectDialog })))
const SearchPalette = lazy(() => import('./search').then((m) => ({ default: m.SearchPalette })))

/** Opens the palette on Ctrl+K / ⌘K anywhere in the app. */
function usePaletteShortcut(setOpen: (fn: (v: boolean) => boolean) => void) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [setOpen])
}

/** Whether something has been open at least once: a lazy dialog stays mounted after that, so it can animate closed. */
function useOpenedOnce(open: boolean): boolean {
  const [opened, setOpened] = useState(open)
  if (open && !opened) setOpened(true)
  return opened
}

/**
 * What a browser does between two documents and a single-page app must do itself: a new page starts at
 * its top, and focus that was on something now gone moves to the page instead of back to the first tab stop.
 */
function usePageChange(pathname: string) {
  const historyAction: string = useNavigationType()
  const shown = useRef(pathname)
  useEffect(() => {
    if (shown.current === pathname) return
    shown.current = pathname
    const main = document.getElementById('main')
    if (historyAction === 'PUSH') main?.scrollTo({ top: 0 })
    // Later, once the page's own autofocus and a closing dialog have placed the focus.
    const t = window.setTimeout(() => {
      if (!document.activeElement || document.activeElement === document.body) main?.focus({ preventScroll: true })
    }, 100)
    return () => window.clearTimeout(t)
  }, [pathname, historyAction])
}

export function Layout() {
  const [dark, toggle] = useTheme()
  const { data: meta } = useMeta()
  const { data: beaconStatus } = useBeaconStatus()
  const { data: projects, isSuccess, isPending } = useProjects()
  const { pathname } = useLocation()
  const last = useLastProject()
  const [creating, setCreating] = useState(false)
  const [searching, setSearching] = useState(false)
  usePaletteShortcut(setSearching)
  usePageChange(pathname)
  const creatingOnce = useOpenedOnce(creating)
  const searchingOnce = useOpenedOnce(searching)
  const brokenPlugins = meta?.plugins.filter((p) => !p.ok).length ?? 0
  // The project of the page, else the last one used (library and app pages keep it in view).
  const routeProject = parseProjectPath(pathname)?.projectId ?? null
  const wanted = routeProject ?? last
  const current = (wanted && projects?.find((p) => p.id === wanted)) || null
  // While the projects load, the remembered project's pages are listed already, so the sidebar doesn't jump.
  const navProject = current?.id ?? (isPending ? wanted : null)
  const list = projects ?? []

  return (
    // The shell is exactly the window: only <main> (and the sidebar's nav) scroll, never the page itself.
    <div className="flex h-full overflow-hidden">
      {/* Skip link: the first tab stop, visible only when focused, jumps past the sidebar to the page. */}
      <button
        type="button"
        onClick={() => document.getElementById('main')?.focus()}
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-surface focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:shadow-lg focus:outline-2 focus:outline-accent"
      >
        Skip to Content
      </button>
      {/* Below 1024px the sidebar collapses to an icon rail so pages keep their width. */}
      <aside className="flex w-14 shrink-0 flex-col border-r border-line bg-surface lg:w-56">
        <Link to="/" className="flex h-14 shrink-0 items-center justify-center gap-2 px-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent lg:justify-start lg:px-4" title="Vaelqairn · All Projects">
          <VaelqairnMark className="size-7 shrink-0" />
          <div className="hidden lg:block">
            <div className="text-[14px] leading-tight font-semibold tracking-tight">Vaelqairn</div>
            <div className="text-[10.5px] leading-tight text-faint">AI System Workbench</div>
          </div>
        </Link>
        <div className="flex shrink-0 flex-col gap-1.5 px-2 pb-1">
          <ProjectSwitcher current={current} projects={list} loading={isPending} onNew={() => setCreating(true)} />
          <button
            type="button"
            onClick={() => setSearching(true)}
            title={current ? `Search “${isolate(current.name)}” or go to a page (Ctrl+K)` : 'Go to a page (Ctrl+K)'}
            className="flex h-8 items-center justify-center gap-2 rounded-md border border-line bg-surface-2/60 px-2.5 text-[13px] text-muted transition-colors hover:border-line-strong hover:text-fg focus-visible:outline-2 focus-visible:outline-accent lg:justify-start"
          >
            <Search className="size-4 shrink-0" />
            <span className="sr-only lg:not-sr-only lg:flex-1 lg:text-left">Search</span>
            <span className="hidden lg:inline-flex" aria-hidden="true">
              <Kbd>Ctrl K</Kbd>
            </span>
          </button>
          <NotificationBell />
        </div>
        <nav aria-label="Main" className="flex flex-1 flex-col overflow-y-auto px-2 py-2">
          <Section title="Project" first>
            {navProject ? (
              PROJECT_PAGES.map(({ sub, label }) => <NavEntry key={sub || 'overview'} to={projectPath(navProject, sub)} label={label} icon={PROJECT_ICONS[sub]} end={!sub} badge={sub === 'runs' ? current?.running_count : undefined} />)
            ) : (
              isSuccess && (
                <>
                  <button
                    type="button"
                    onClick={() => setCreating(true)}
                    title="Create a Project"
                    className="flex h-8 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent lg:hidden"
                  >
                    <Plus className="size-4" />
                    <span className="sr-only">Create a Project</span>
                  </button>
                  <div className="hidden rounded-md border border-dashed border-line-strong px-3 py-2.5 lg:block">
                    <p className="text-xs text-muted">{list.length ? 'Pick a project to see its runs, chats and findings.' : 'Everything starts with a project: its targets, runs, chats, findings and report.'}</p>
                    {list.length ? (
                      <Link to="/" className="mt-2 inline-block text-xs font-medium text-accent hover:underline">
                        All Projects
                      </Link>
                    ) : (
                      <Button size="sm" variant="primary" className="mt-2 w-full" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
                        Create a Project
                      </Button>
                    )}
                  </div>
                </>
              )
            )}
          </Section>
          <Section title="Library">
            {LIBRARY.map((item) => (
              <NavEntry key={item.to} {...item} />
            ))}
          </Section>
          <Section title="App">
            {APP.map((item) => (
              <NavEntry key={item.to} {...item} live={item.to === '/beacon' && !!beaconStatus?.running} />
            ))}
          </Section>
        </nav>
        {brokenPlugins > 0 && (
          <NavLink
            to="/"
            title={`${brokenPlugins} plugin${brokenPlugins > 1 ? 's' : ''} failed to load`}
            className="mx-2 mb-2 flex items-center justify-center gap-2 rounded-md border border-warn/30 bg-warn-soft px-2.5 py-1.5 text-xs text-warn lg:justify-start"
          >
            <TriangleExclamationPoint className="size-3.5 shrink-0" />
            <span className="hidden lg:inline">
              {brokenPlugins} plugin{brokenPlugins > 1 ? 's' : ''} failed
            </span>
          </NavLink>
        )}
        <div className="flex flex-col items-center gap-1 border-t border-line px-3 py-2 lg:flex-row lg:justify-between">
          <span className="text-[11px] text-faint">v{meta?.version ?? '…'}</span>
          <button
            type="button"
            onClick={toggle}
            className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
            title={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {dark ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </button>
        </div>
      </aside>
      {/* ``relative``: absolutely positioned content (sr-only labels, popovers) is placed inside <main>'s
          scroll area; without it, an element far down a long page would stretch the document and
          scroll the whole window past the sidebar. */}
      <main id="main" tabIndex={-1} className="relative min-w-0 flex-1 overflow-y-auto focus:outline-none">
        {/* Pages are loaded on first visit (code splitting): the shell stays while one loads. */}
        <Suspense fallback={<Loading />}>
          <Outlet />
        </Suspense>
      </main>
      <ServerDownBanner />
      <Suspense fallback={null}>
        {creatingOnce && <NewProjectDialog open={creating} onOpenChange={setCreating} />}
        {searchingOnce && <SearchPalette open={searching} onOpenChange={setSearching} project={current} projects={list} />}
      </Suspense>
    </div>
  )
}

/** Sets the browser tab title ("Runs · Vaelqairn") while a page is shown. */
export function useDocumentTitle(title: string | null | undefined) {
  useEffect(() => {
    if (!title) return
    const previous = document.title
    document.title = `${title} · Vaelqairn`
    return () => {
      document.title = previous
    }
  }, [title])
}

export function Page({
  title,
  subtitle,
  actions,
  children,
  wide,
  breadcrumb,
  docTitle,
}: {
  title: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  children: ReactNode
  wide?: boolean
  breadcrumb?: ReactNode
  /** Browser tab title; defaults to ``title`` when it is plain text. */
  docTitle?: string
}) {
  useDocumentTitle(docTitle ?? (typeof title === 'string' ? title : null))
  return (
    <div className={cn('mx-auto px-6 py-5', wide ? 'max-w-[1600px]' : 'max-w-6xl')}>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          {breadcrumb && (
            <nav aria-label="Breadcrumb" className="mb-1 flex min-w-0 flex-wrap items-center gap-1 text-xs text-muted">
              {breadcrumb}
            </nav>
          )}
          <h1 className="truncate text-xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <div className="mt-0.5 text-[13px] text-muted">{subtitle}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  )
}

/** Breadcrumb trail: links separated by "›" (the last item is the current page). */
export function Crumbs({ items }: { items: { label: ReactNode; to?: string }[] }) {
  return (
    <>
      {items.map((item, i) => (
        <span key={i} className="flex min-w-0 items-center gap-1">
          {i > 0 && <span aria-hidden="true">›</span>}
          {item.to ? (
            <Link to={item.to} className="max-w-60 truncate hover:text-fg">
              {item.label}
            </Link>
          ) : (
            <span className="max-w-60 truncate" aria-current="page">
              {item.label}
            </span>
          )}
        </span>
      ))}
    </>
  )
}

/** Unknown URLs: say so instead of silently showing the home page. */
export function NotFoundPage() {
  const navigate = useNavigate()
  return (
    <Page title="Page Not Found">
      <EmptyState
        title="This Page Does Not Exist"
        action={
          <Button variant="primary" onClick={() => navigate('/')}>
            Go to Projects
          </Button>
        }
      >
        The link may be outdated, or the run, prompt set or project it pointed to was deleted.
      </EmptyState>
    </Page>
  )
}

/** A detail page whose item (run, prompt set, project) is gone or failed to load: say which, offer a way back. */
export function MissingItem({ what, error, backTo, backLabel }: { what: string; error?: unknown; backTo: string; backLabel: string }) {
  const navigate = useNavigate()
  const message = errorMessage(error)
  // No error (nothing came back) or the server's 404; any other failure is shown as it is.
  const notFound = error instanceof ApiError ? error.status === 404 : !message
  const title = notFound ? `${what} Not Found` : `Could Not Load the ${what}`
  return (
    <Page
      title={title}
      breadcrumb={
        <Link to={backTo} className="hover:text-fg">
          {backLabel}
        </Link>
      }
    >
      <EmptyState
        title={notFound ? `This ${what} Does Not Exist` : title}
        action={
          <Button variant="primary" onClick={() => navigate(backTo)}>
            Back to {backLabel}
          </Button>
        }
      >
        {notFound ? `It may have been deleted, or the link is outdated.` : message}
      </EmptyState>
    </Page>
  )
}

/** Whether a query's outcome says the server is down (``true``), answering (``false``) or neither (``null``). */
export function serverDownAfter(action: { type: string; error?: unknown }): boolean | null {
  if (action.type === 'success') return false
  if (action.type === 'error') return action.error instanceof ApiError && action.error.status === 0 ? true : false
  return null
}

/**
 * While the server does not answer (a request failed to reach it), a banner says so, so pages showing
 * cached data or a spinner are not taken at face value. It checks every few seconds and refreshes the
 * page's data once the server is back.
 */
function ServerDownBanner() {
  const qc = useQueryClient()
  const [down, setDown] = useState(false)
  useEffect(
    () =>
      qc.getQueryCache().subscribe((e) => {
        if (e.type !== 'updated') return
        const next = serverDownAfter(e.action)
        if (next !== null) setDown(next)
      }),
    [qc],
  )
  useEffect(() => {
    if (!down) return
    const t = window.setInterval(() => {
      fetch('/api/meta')
        .then((r) => {
          if (!r.ok) return
          setDown(false)
          void qc.invalidateQueries()
        })
        .catch(() => undefined)
    }, 3000)
    return () => window.clearInterval(t)
  }, [down, qc])
  if (!down) return null
  return (
    <div role="alert" className="fixed top-3 left-1/2 z-[60] w-max max-w-[calc(100vw-32px)] -translate-x-1/2 rounded-lg border border-warn/40 bg-surface px-3.5 py-2 text-[13px] text-warn shadow-lg">
      The Vaelqairn server is not answering, so this page may be out of date. Start it again if it stopped; the page refreshes once it is back.
    </div>
  )
}

/** A page's code that could not be downloaded: the server stopped, or was updated since this tab opened. */
export function isChunkLoadError(error: unknown): boolean {
  return /dynamically imported module|Importing a module script failed|Failed to load module script/i.test(errorMessage(error))
}

/** Shown inside the app shell when a page crashes, so navigation keeps working. */
export function RouteError() {
  const error = useRouteError()
  const navigate = useNavigate()
  const message = isRouteErrorResponse(error) ? `${error.status} ${error.statusText}` : errorMessage(error)
  useEffect(() => {
    console.error(error)
  }, [error])
  if (isChunkLoadError(error)) {
    return (
      <Page title="Page Not Loaded">
        <EmptyState
          icon={<TriangleExclamationPoint className="size-8 text-warn" />}
          title="This Page Could Not Be Loaded"
          action={
            <Button variant="primary" icon={<RotateCcw className="size-3.5" />} onClick={() => window.location.reload()}>
              Reload
            </Button>
          }
        >
          The Vaelqairn server did not send this page: it has stopped, or was updated since this tab opened. Start it again if it stopped, then reload.
        </EmptyState>
      </Page>
    )
  }
  return (
    <Page title="Something Went Wrong">
      <EmptyState
        icon={<TriangleExclamationPoint className="size-8 text-warn" />}
        title="This Page Could Not Be Displayed"
        action={
          <div className="flex justify-center gap-2">
            <Button variant="primary" icon={<RotateCcw className="size-3.5" />} onClick={() => window.location.reload()}>
              Reload
            </Button>
            <Button onClick={() => navigate('/')}>Go to Projects</Button>
          </div>
        }
      >
        <p>Your data is safe; only the view failed. Reload the page, or report the message below if it keeps happening.</p>
        <pre className="mt-3 max-h-40 overflow-auto rounded-md bg-surface-2 p-2 text-left font-mono text-[11.5px] whitespace-pre-wrap text-err">{message}</pre>
      </EmptyState>
    </Page>
  )
}
