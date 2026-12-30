import * as RDialog from '@radix-ui/react-dialog'
import * as RMenu from '@radix-ui/react-dropdown-menu'
import * as RTabs from '@radix-ui/react-tabs'
import * as RTooltip from '@radix-ui/react-tooltip'
import { Check, LoaderCircle, X } from 'lucide-react'
import {
  Children,
  Fragment,
  cloneElement,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type KeyboardEvent,
  type ReactNode,
  type ThHTMLAttributes,
} from 'react'
import { UNSAFE_DataRouterContext, useBlocker, useLocation } from 'react-router'
import { cn, errorMessage } from '../lib/utils'

/* ------------------------------------------------------------------ names in sentences */
/**
 * Each “quoted” name in a sentence in its own bidi isolate: a name from a target or a user may carry
 * direction controls (U+202E) that would otherwise reverse the rest of the sentence. Other nodes pass through.
 */
export function isolateQuoted(node: ReactNode): ReactNode {
  if (typeof node !== 'string' || !node.includes('“')) return node
  return node.split(/(“[^”]*”)/).map((part, i) =>
    i % 2 ? (
      <Fragment key={i}>
        “<bdi>{part.slice(1, -1)}</bdi>”
      </Fragment>
    ) : (
      part
    ),
  )
}

/* ------------------------------------------------------------------ buttons */
type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'subtle'
// Hover styles only on enabled buttons: disabled ones keep pointer events so their title can say why.
const variants: Record<Variant, string> = {
  primary: 'bg-accent text-accent-fg enabled:hover:bg-accent-hover border border-transparent shadow-sm',
  secondary: 'bg-surface text-fg border border-line enabled:hover:bg-surface-2 enabled:hover:border-line-strong shadow-xs',
  subtle: 'bg-surface-2 text-fg border border-transparent enabled:hover:bg-surface-3',
  ghost: 'bg-transparent text-muted enabled:hover:text-fg enabled:hover:bg-surface-2 border border-transparent',
  danger: 'bg-surface text-err border border-line enabled:hover:bg-err-soft enabled:hover:border-err/40',
}

// The same looks for a link (``:enabled`` never matches an <a>, so its hover styles are unconditional).
const linkVariants: Record<Variant, string> = {
  primary: 'bg-accent text-accent-fg hover:bg-accent-hover border border-transparent shadow-sm',
  secondary: 'bg-surface text-fg border border-line hover:bg-surface-2 hover:border-line-strong shadow-xs',
  subtle: 'bg-surface-2 text-fg border border-transparent hover:bg-surface-3',
  ghost: 'bg-transparent text-muted hover:text-fg hover:bg-surface-2 border border-transparent',
  danger: 'bg-surface text-err border border-line hover:bg-err-soft hover:border-err/40',
}

type Size = 'xs' | 'sm' | 'md'
const buttonBase = 'inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors select-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent'
const sizes: Record<Size, string> = { md: 'h-8 px-3 text-[13px]', sm: 'h-7 px-2.5 text-xs', xs: 'h-6 px-2 text-xs' }

/**
 * Classes that make a router ``<Link>`` look like a ``Button`` (navigation stays a link: middle-click,
 * open in new tab). Put the icon inside the link as a child.
 */
export function buttonLinkClass(variant: Variant = 'secondary', size: Size = 'md', className?: string): string {
  return cn(buttonBase, sizes[size], linkVariants[variant], className)
}

export interface ButtonProps extends ComponentProps<'button'> {
  variant?: Variant
  size?: Size
  icon?: ReactNode
  loading?: boolean
}

export function Button({ variant = 'secondary', size = 'md', icon, loading, className, children, disabled, type = 'button', ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={cn(
        buttonBase,
        'disabled:cursor-not-allowed disabled:opacity-50',
        sizes[size],
        !children && (size === 'md' ? 'w-8 px-0' : size === 'sm' ? 'w-7 px-0' : 'w-6 px-0'),
        variants[variant],
        className,
      )}
      {...rest}
    >
      {loading ? <LoaderCircle className="size-3.5 animate-spin" /> : icon}
      {children}
    </button>
  )
}

/**
 * Keyboard support for a clickable element that is not a button (table row, card): Enter or Space
 * on the focused element itself activates it. Pair with ``tabIndex={0}``.
 */
export function onActivateKey(activate: () => void) {
  return (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) return
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      activate()
    }
  }
}

/** Focus ring for clickable rows made focusable with ``tabIndex``. */
export const focusRing = 'focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent'

/* ------------------------------------------------------------------ inputs */
const field =
  'w-full rounded-md border border-line bg-surface px-2.5 text-[13px] text-fg placeholder:text-faint shadow-xs transition-colors focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20 disabled:opacity-60 aria-[invalid=true]:border-err'

// Each control gets an id unless given one: browsers expect every form field to have an id or a name
// (autofill; Chrome DevTools reports the ones without), and many here are labeled by aria-label alone.
export function Input({ className, id, ...rest }: ComponentProps<'input'>) {
  const autoId = useId()
  return <input id={id ?? autoId} className={cn(field, 'h-8', className)} {...rest} />
}

export function Textarea({ className, id, ...rest }: ComponentProps<'textarea'>) {
  const autoId = useId()
  return <textarea id={id ?? autoId} className={cn(field, 'min-h-[72px] py-1.5 leading-relaxed', className)} {...rest} />
}

export function Select({ className, children, id, ...rest }: ComponentProps<'select'>) {
  const autoId = useId()
  return (
    <select id={id ?? autoId} className={cn(field, 'h-8 pr-7', className)} {...rest}>
      {children}
    </select>
  )
}

/**
 * Arrow keys on a ``role="radio"`` button of a ``role="radiogroup"``, which a screen reader announces as
 * the way to move: focus the next choice and, as radio buttons do, choose it (``choose: false`` where
 * choosing acts at once).
 */
export function radioArrows(e: KeyboardEvent<HTMLElement>, choose = true) {
  const step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
  if (!step) return
  const radios = Array.from(e.currentTarget.closest('[role="radiogroup"]')?.querySelectorAll<HTMLButtonElement>('[role="radio"]:not(:disabled)') ?? [])
  const at = radios.findIndex((r) => r === document.activeElement)
  if (at < 0 || radios.length < 2) return
  e.preventDefault()
  const next = radios[(at + step + radios.length) % radios.length]
  next.focus()
  if (choose) next.click()
}

/** A choice of a few, side by side. */
export function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: readonly { value: T; label: string; disabled?: boolean }[]; onChange: (v: T) => void }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex flex-wrap self-start rounded-md border border-line p-0.5 text-[13px]">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          disabled={o.disabled}
          onClick={() => onChange(o.value)}
          onKeyDown={radioArrows}
          className={cn('rounded px-3 py-1 font-medium transition-colors focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-50', value === o.value ? 'bg-accent-soft text-accent' : 'text-muted enabled:hover:text-fg')}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}

export function Checkbox({ checked, onChange, label, className, disabled, ariaLabel, describedBy, name, tabIndex }: { checked: boolean; onChange: (v: boolean) => void; label?: ReactNode; className?: string; disabled?: boolean; ariaLabel?: string; describedBy?: string; name?: string; tabIndex?: number }) {
  // Browsers expect every form control to have an id or name (autofill, devtools issues).
  const id = useId()
  return (
    // ``relative``: keeps the hidden input inside its label; in a scrolled table it would widen the whole page.
    <label className={cn('relative inline-flex cursor-pointer items-center gap-2 text-[13px] select-none', disabled && 'opacity-60', className)}>
      {/* The (hidden) input comes first so the visible box can show its keyboard focus. */}
      <input type="checkbox" id={id} name={name} className="peer sr-only" checked={checked} disabled={disabled} tabIndex={tabIndex} aria-label={ariaLabel} aria-describedby={describedBy} onChange={(e) => onChange(e.target.checked)} />
      <span
        className={cn(
          'flex size-4 shrink-0 items-center justify-center rounded border transition-colors peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent',
          checked ? 'border-accent bg-accent text-accent-fg' : 'border-line-strong bg-surface',
        )}
      >
        {checked && <Check className="size-3" strokeWidth={3} />}
      </span>
      {label}
    </label>
  )
}

const FieldHintCtx = createContext<{ describedBy?: string; invalid: boolean }>({ invalid: false })

/**
 * For a composite control inside a ``Field`` (one the Field cannot label directly): the id of the
 * Field's help or error text, to pass as ``aria-describedby`` so screen readers read it.
 */
export function useFieldHint() {
  return useContext(FieldHintCtx)
}

/** Form controls a Field can label directly (its own primitives and native controls). */
const LABELABLE = new Set<unknown>(['input', 'select', 'textarea', Input, Select, Textarea])

export function Field({ label, help, error, children, className, required }: { label?: ReactNode; help?: ReactNode; error?: ReactNode; children: ReactNode; className?: string; required?: boolean }) {
  const autoId = useId()
  const hintId = `${autoId}-hint`
  // A single input/select/textarea child gets an id the label points at (click to focus, screen
  // readers announce the label) and is described by the help or error text.
  const only = Children.count(children) === 1 ? Children.only(children) : null
  const control = isValidElement<{ id?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean; 'aria-required'?: boolean }>(only) && LABELABLE.has(only.type) ? only : null
  const controlId = control ? (control.props.id ?? autoId) : undefined
  const hasHint = !!(help || error)
  const content = control
    ? cloneElement(control, {
        id: controlId,
        'aria-describedby': [control.props['aria-describedby'], hasHint ? hintId : null].filter(Boolean).join(' ') || undefined,
        ...(error ? { 'aria-invalid': true } : {}),
        // The visible asterisk is hidden from screen readers ("Title star"); they hear "required" instead.
        ...(required ? { 'aria-required': true } : {}),
      })
    : children
  // Composite controls (number, list, picker widgets) read the help text's id with ``useFieldHint``.
  const fieldHint = useMemo(() => ({ describedBy: hasHint ? hintId : undefined, invalid: !!error }), [hasHint, hintId, error])
  // A composite child (a tag editor, an input with a button) has no single control to label: its caption
  // is plain text then, as a <label> pointing at nothing is reported as an unassociated label.
  const Caption = control ? 'label' : 'div'
  return (
    <div className={cn('flex min-w-0 flex-col gap-1', className)}>
      {label && (
        <Caption className="text-xs font-medium text-fg" htmlFor={controlId}>
          {label}
          {required && (
            <span className="ml-0.5 text-err" aria-hidden="true">
              *
            </span>
          )}
        </Caption>
      )}
      {control ? content : <FieldHintCtx value={fieldHint}>{content}</FieldHintCtx>}
      {help && !error && (
        <p id={hintId} className="text-[11.5px] leading-snug break-words text-muted">
          {isolateQuoted(help)}
        </p>
      )}
      {error && (
        <p id={hintId} className="text-[11.5px] leading-snug break-words text-err">
          {error}
        </p>
      )}
    </div>
  )
}

/* ------------------------------------------------------------------ display */
export type Tone = 'neutral' | 'accent' | 'ok' | 'warn' | 'err' | 'info'
const tones: Record<Tone, string> = {
  neutral: 'bg-surface-2 text-muted border-line',
  accent: 'bg-accent-soft text-accent border-accent/25',
  ok: 'bg-ok-soft text-ok border-ok/25',
  warn: 'bg-warn-soft text-warn border-warn/25',
  err: 'bg-err-soft text-err border-err/25',
  info: 'bg-info-soft text-info border-info/25',
}

export function Badge({ tone = 'neutral', children, className, title }: { tone?: Tone; children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cn('inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[11px] font-medium whitespace-nowrap', tones[tone], className)}>
      {/* A lone text gets its own box, so a badge with a width limit ends it in an ellipsis. */}
      {typeof children === 'string' ? <span className="truncate">{children}</span> : children}
    </span>
  )
}

export function Card({ id, title, actions, children, className, bodyClassName, subtitle }: { id?: string; title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section id={id} className={cn('rounded-lg border border-line bg-surface shadow-xs', className)}>
      {(title || actions) && (
        // The buttons take a line of their own before they squeeze the title away (narrow screens).
        <header className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-line px-4 py-2">
          <div className="min-w-0 flex-1 basis-32">
            {/* A long text title is clipped to two lines; the tooltip keeps the rest readable. */}
            {title && (
              // h2: a card is a section of the page (h1) or of a dialog (h2 title); an h3 skipped a level.
              <h2 className="line-clamp-2 text-[13px] font-semibold" title={typeof title === 'string' ? title : undefined}>
                {title}
              </h2>
            )}
            {subtitle && <p className="text-xs text-muted">{subtitle}</p>}
          </div>
          {actions && <div className="flex max-w-full flex-wrap items-center gap-1.5">{actions}</div>}
        </header>
      )}
      <div className={cn('p-4', bodyClassName)}>{children}</div>
    </section>
  )
}

export function Spinner({ className }: { className?: string }) {
  return <LoaderCircle className={cn('size-4 animate-spin text-muted', className)} />
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 p-6 text-sm text-muted">
      <Spinner /> {label}
    </div>
  )
}

export function EmptyState({ icon, title, children, action, footer }: { icon?: ReactNode; title: ReactNode; children?: ReactNode; action?: ReactNode; footer?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-line-strong px-6 py-12 text-center">
      {icon && <div className="text-faint">{icon}</div>}
      <p className="text-sm font-medium">{title}</p>
      {children && <div className="max-w-md text-[13px] text-muted">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
      {footer && <div className="mt-4 w-full max-w-md">{footer}</div>}
    </div>
  )
}

export function ErrorBox({ error, className }: { error: unknown; className?: string }) {
  if (!error) return null
  const msg = errorMessage(error)
  return (
    <div role="alert" className={cn('rounded-md border border-err/30 bg-err-soft px-3 py-2 text-[13px] whitespace-pre-wrap break-words text-err', className)}>
      {msg}
    </div>
  )
}

/** A list that failed to load, said as such: an empty state in its place would claim there is nothing. */
export function LoadError({ what, error, className }: { what: string; error: unknown; className?: string }) {
  if (!error) return null
  return <ErrorBox error={`Could not load the ${what}: ${errorMessage(error)}`} className={className} />
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="rounded border border-line bg-surface-2 px-1 font-mono text-[10.5px] text-muted">{children}</kbd>
}

/* ------------------------------------------------------------------ tabs */
/** ``wrap``: more tabs than fit go into another row, for a narrow panel where a cut-off tab would go unnoticed. */
export function Tabs({ value, onValueChange, tabs, children, className, wrap = false }: { value: string; onValueChange: (v: string) => void; tabs: { id: string; label: ReactNode }[]; children: ReactNode; className?: string; wrap?: boolean }) {
  return (
    <RTabs.Root value={value} onValueChange={onValueChange} className={className}>
      {/* The baseline is an inset shadow (not a border the triggers overlap with a negative margin),
          so the scrollable list never gets a stray vertical scrollbar. */}
      <RTabs.List className={cn('mb-4 flex gap-1 shadow-[inset_0_-1px_0_0_var(--border)]', wrap ? 'flex-wrap' : 'overflow-x-auto overflow-y-hidden')}>
        {tabs.map((t) => (
          <RTabs.Trigger
            key={t.id}
            value={t.id}
            className="inline-flex h-9 items-center gap-1.5 rounded-t-md border-b-2 border-transparent px-3 text-[13px] font-medium whitespace-nowrap text-muted transition-colors hover:text-fg focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent data-[state=active]:border-accent data-[state=active]:text-fg"
          >
            {t.label}
          </RTabs.Trigger>
        ))}
      </RTabs.List>
      {children}
    </RTabs.Root>
  )
}
export const TabPanel = RTabs.Content

/* ------------------------------------------------------------------ hints */
/**
 * A small explanation for a label, badge or value: a focusable trigger whose text opens on hover,
 * keyboard focus and tap (a plain ``title`` reaches neither keyboard nor touch users). Screen readers
 * read the text as the trigger's description.
 */
export function Hint({ content, children, className, side = 'top' }: { content: ReactNode; children: ReactNode; className?: string; side?: 'top' | 'bottom' | 'left' | 'right' }) {
  const [open, setOpen] = useState(false)
  return (
    <RTooltip.Provider delayDuration={200}>
      <RTooltip.Root open={open} onOpenChange={setOpen}>
        <RTooltip.Trigger asChild>
          <button
            type="button"
            // Radix closes a tooltip on click; a tap (touch) should toggle it instead.
            onClick={(e) => {
              e.preventDefault()
              setOpen((o) => !o)
            }}
            className={cn('inline-flex cursor-help items-center rounded focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent', className)}
          >
            {children}
          </button>
        </RTooltip.Trigger>
        <RTooltip.Portal>
          <RTooltip.Content side={side} sideOffset={4} collisionPadding={8} className="z-[70] max-w-xs rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs leading-snug font-normal tracking-normal text-fg normal-case shadow-lg">
            {content}
          </RTooltip.Content>
        </RTooltip.Portal>
      </RTooltip.Root>
    </RTooltip.Provider>
  )
}

/* ------------------------------------------------------------------ dialogs */
/** What a dialog with unsaved input asks before it closes (see ``useGuardedClose``). */
export interface DiscardPrompt {
  title?: string
  body?: ReactNode
  confirmLabel?: string
}

/**
 * ``onOpenChange`` for a dialog that holds unsaved input: closing it while ``dirty`` asks first
 * (Esc, the close button and the dialog's own Cancel button all go through it). Resolves to whether it closed.
 */
export function useGuardedClose(onOpenChange: (open: boolean) => void, dirty: boolean, prompt?: DiscardPrompt) {
  const feedback = useContext(FeedbackCtx)
  const { title, body, confirmLabel } = prompt ?? {}
  return useCallback(
    async (open: boolean): Promise<boolean> => {
      if (open || !dirty || !feedback) {
        onOpenChange(open)
        return !open
      }
      const ok = await feedback.confirm({
        title: title ?? 'Discard Changes?',
        body: body ?? 'What you entered in this dialog has not been saved and will be lost.',
        confirmLabel: confirmLabel ?? 'Discard',
        danger: true,
      })
      if (ok) onOpenChange(false)
      return ok
    },
    [onOpenChange, dirty, feedback, title, body, confirmLabel],
  )
}

/** Unsaved input that leaving the page would lose (see ``useLeaveGuard``). */
export interface LeaveGuard {
  prompt: DiscardPrompt
  /** Only Back and Forward ask: a dialog's own Save may navigate before the dialog has closed. */
  backOnly?: boolean
  /** The search parameter that picks what the page edits: changing it leaves that too. */
  param?: string
}

/** The guard that asks before going from ``from`` to ``to`` (the newest first), if any. */
export function guardFor(guards: readonly LeaveGuard[], historyAction: string, from: string, to: string, fromSearch = '', toSearch = ''): LeaveGuard | undefined {
  const picked = (search: string, param: string) => new URLSearchParams(search).get(param)
  const leaves = (g: LeaveGuard) => from !== to || (!!g.param && picked(fromSearch, g.param) !== picked(toSearch, g.param))
  return [...guards].reverse().find((g) => (!g.backOnly || historyAction === 'POP') && leaves(g))
}

const LeaveGuardCtx = createContext<((g: LeaveGuard) => () => void) | null>(null)

/** While ``active``, leaving the page (a link, Back, a reload) asks first. */
export function useLeaveGuard(active: boolean, prompt: DiscardPrompt, backOnly = false, param?: string) {
  const register = useContext(LeaveGuardCtx)
  const { title, body, confirmLabel } = prompt
  useEffect(() => {
    if (!active) return
    const onBefore = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', onBefore)
    const unregister = register?.({ prompt: { title, body, confirmLabel }, backOnly, param })
    return () => {
      window.removeEventListener('beforeunload', onBefore)
      unregister?.()
    }
  }, [active, register, title, body, confirmLabel, backOnly, param])
}

/** The app's one navigation blocker (a router consults only its newest), asking for every registered guard. */
function LeaveBlocker({ guards, confirm }: { guards: { current: LeaveGuard[] }; confirm: (o: Omit<Confirm, 'resolve'>) => Promise<boolean> }) {
  const asking = useRef<LeaveGuard | undefined>(undefined)
  const blocker = useBlocker(({ historyAction, currentLocation, nextLocation }) => {
    asking.current = guardFor(guards.current, historyAction, currentLocation.pathname, nextLocation.pathname, currentLocation.search, nextLocation.search)
    return !!asking.current
  })
  useEffect(() => {
    if (blocker.state !== 'blocked') return
    const p = asking.current?.prompt ?? {}
    let canceled = false
    void confirm({ title: p.title ?? 'Discard Unsaved Changes?', body: p.body ?? 'What you entered has not been saved and will be lost.', confirmLabel: p.confirmLabel ?? 'Discard Changes', danger: true }).then((ok) => {
      if (canceled) return
      if (ok) blocker.proceed()
      else blocker.reset()
    })
    return () => {
      canceled = true
    }
  }, [blocker, confirm])
  return null
}

/** A confirmation left open when the page changes asked about a page that is gone: it closes as canceled. */
function CloseOnNavigate({ open, onLeave }: { open: boolean; onLeave: () => void }) {
  const { pathname } = useLocation()
  const openedAt = useRef(pathname)
  useEffect(() => {
    if (open) openedAt.current = pathname
    // Only when it opens: a navigation in the same update counts as where it was opened.
    // eslint-disable-next-line react-hooks/exhaustive-deps -- pathname is read, not watched
  }, [open])
  useEffect(() => {
    if (open && pathname !== openedAt.current) onLeave()
  }, [open, pathname, onLeave])
  return null
}

/** The last element outside any dialog that opened one: where focus goes back when a dialog opened from
 * inside another (cURL import → target editor) closes after its opener is gone. */
let outerOpener: HTMLElement | null = null

/** The button of a menu that has just closed, until the focus is back on it. */
let closingMenuButton: HTMLElement | null = null

/**
 * The opener often goes away just after it has the focus back (the row it sits in is deleted once the
 * server answers): the focus then moves to the page rather than to <body>.
 */
function keepFocusInPage(el: HTMLElement) {
  const stop = () => {
    watch.disconnect()
    el.removeEventListener('blur', onBlur)
  }
  const onBlur = () => window.setTimeout(() => el.isConnected && stop(), 0)
  const watch = new MutationObserver(() => {
    if (el.isConnected) return
    stop()
    if (!document.activeElement || document.activeElement === document.body) document.querySelector<HTMLElement>('main')?.focus({ preventScroll: true })
  })
  watch.observe(document.body, { childList: true, subtree: true })
  el.addEventListener('blur', onBlur)
}

const NO_OPENER: { element: HTMLElement | null; menu: boolean } = { element: null, menu: false }

/** What opens a dialog right now: the element with the focus or, for a menu item (gone with its menu), the menu's button. */
function focusedOpener(): typeof NO_OPENER {
  const active = document.activeElement
  const menu = active?.closest('[role=menu]')
  if (menu) return { element: document.getElementById(menu.getAttribute('aria-labelledby') ?? ''), menu: true }
  // A dialog loaded on demand can open when the menu is gone and its button does not have the focus back yet.
  if (!active || active === document.body) return { element: closingMenuButton, menu: closingMenuButton !== null }
  return { element: active instanceof HTMLElement ? active : null, menu: false }
}

/**
 * Where the focus goes when a dialog closes: the element that opened it. When that element is gone (the
 * dialog was opened from another dialog that has closed since, or the row it belonged to was deleted) the
 * focus would fall to <body> and a keyboard user starts again at the top of the page: it goes to a dialog
 * still open, else the outer opener, else the page's main region.
 */
export function useReturnFocus(open: boolean): (e: Event) => void {
  const opener = useRef<HTMLElement | null>(null)
  // The page a menu was on when one of its items opened the dialog.
  const menuPage = useRef<string | null>(null)
  // Read while rendering: once a dialog loaded on demand is mounted, its first field already has the focus.
  const [at, setAt] = useState(() => ({ open, ...(open ? focusedOpener() : NO_OPENER) }))
  if (at.open !== open) setAt({ open, ...(open ? focusedOpener() : NO_OPENER) })
  useLayoutEffect(() => {
    if (!at.open) return
    menuPage.current = at.menu ? window.location.pathname : null
    opener.current = at.element
    if (at.element && !at.element.closest('[role=dialog],[role=alertdialog]')) outerOpener = at.element
  }, [at])
  return useCallback((e: Event) => {
    e.preventDefault()
    // Radix re-records the opener when its focus scope re-mounts (by then inside the dialog); return to the one recorded at open.
    // The dialog led to another page: the menu's button (in the sidebar) is not where the user is now.
    if (menuPage.current !== null && menuPage.current !== window.location.pathname) {
      window.setTimeout(() => {
        if (!document.activeElement || document.activeElement === document.body) document.querySelector<HTMLElement>('main')?.focus()
      }, 0)
      return
    }
    if (opener.current?.isConnected) {
      opener.current.focus({ preventScroll: true })
      keepFocusInPage(opener.current)
      return
    }
    // Decide once every dialog closing together has placed the focus (a confirmation closes with the
    // dialog it discards, whose opener is still there): only a focus left on <body> needs a home.
    window.setTimeout(() => {
      const active = document.activeElement
      if (active && active !== document.body && active.isConnected) return
      // A dialog still open (the result drawer under a closed finding dialog) keeps the focus inside it.
      const open = document.querySelectorAll<HTMLElement>('[role=dialog],[role=alertdialog]')
      const target = open.length ? open[open.length - 1] : outerOpener?.isConnected ? outerOpener : document.querySelector<HTMLElement>('main')
      target?.focus()
    }, 0)
  }, [])
}

/** The first text field, select or text area of a dialog's body: where typing starts when it opens. */
const FIRST_FIELD = '[data-dialog-body] :is(input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]), select, textarea):not(:disabled)'

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  wide,
  dirty = false,
  discardPrompt,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  title: ReactNode
  description?: ReactNode
  children: ReactNode
  footer?: ReactNode
  wide?: boolean
  /** Unsaved input: a click outside no longer closes the dialog, and Esc or Close ask before discarding. */
  dirty?: boolean
  discardPrompt?: DiscardPrompt
}) {
  const guardedChange = useGuardedClose(onOpenChange, dirty, discardPrompt)
  useLeaveGuard(open && dirty, { body: 'What you entered in this dialog has not been saved and will be lost.', ...discardPrompt }, true)
  const returnFocus = useReturnFocus(open)
  return (
    <RDialog.Root open={open} onOpenChange={guardedChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[1px]" />
        <RDialog.Content
          // Without a description, opt out of aria-describedby instead of repeating the title.
          {...(description ? {} : { 'aria-describedby': undefined })}
          onInteractOutside={dirty ? (e) => e.preventDefault() : keepOpenForToasts}
          onCloseAutoFocus={returnFocus}
          // A field marked ``data-autofocus`` gets the focus, else the first field or filter of the body.
          // Radix alone focuses the first tabbable element, which is the header's Close button (and React's
          // autoFocus is lost when the dialog opens over another one, e.g. the result drawer).
          onOpenAutoFocus={(e) => {
            const root = e.currentTarget as HTMLElement | null
            const field = root?.querySelector<HTMLElement>('[data-autofocus]') ?? root?.querySelector<HTMLElement>(FIRST_FIELD)
            if (field) {
              e.preventDefault()
              field.focus()
            }
          }}
          className={cn(
            'fixed top-1/2 left-1/2 z-50 flex max-h-[88vh] w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-xl border border-line bg-surface shadow-2xl focus:outline-none',
            // On a short window (a phone on its side, 200% zoom) header and footer would leave the body a
            // strip: the dialog scrolls as a whole instead.
            '[@media(max-height:600px)]:max-h-[96vh] [@media(max-height:600px)]:overflow-y-auto',
            wide ? 'max-w-4xl' : 'max-w-lg',
          )}
        >
          <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3.5">
            <div className="min-w-0">
              {/* Clamped: a long target name would otherwise leave a phone-sized dialog no room for its fields. */}
              <RDialog.Title className="line-clamp-3 text-[15px] font-semibold break-words" title={typeof title === 'string' ? title : undefined}>
                {isolateQuoted(title)}
              </RDialog.Title>
              {description && <RDialog.Description className="mt-0.5 text-[13px] text-muted">{isolateQuoted(description)}</RDialog.Description>}
            </div>
            <RDialog.Close asChild>
              <Button variant="ghost" size="sm" icon={<X className="size-4" />} aria-label="Close" />
            </RDialog.Close>
          </div>
          <div data-dialog-body="" className="min-h-0 flex-1 overflow-y-auto px-5 py-4 [@media(max-height:600px)]:flex-none [@media(max-height:600px)]:overflow-visible">
            {children}
          </div>
          {footer && <div className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  )
}

/** Using a toast (its Undo, its close button) is no click outside the dialog it lies over. Each toast is
 * marked, not their container: a toast that closed on the click has already left the page. */
function keepOpenForToasts(e: CustomEvent<{ originalEvent: Event }>) {
  const at = e.detail.originalEvent.target
  if (at instanceof Element && at.closest('[data-toast]')) e.preventDefault()
}

export function Drawer({ open, onOpenChange, title, subtitle, children, actions, width = 'max-w-3xl' }: { open: boolean; onOpenChange: (v: boolean) => void; title: ReactNode; subtitle?: ReactNode; children: ReactNode; actions?: ReactNode; width?: string }) {
  const returnFocus = useReturnFocus(open)
  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/30" />
        <RDialog.Content
          {...(subtitle ? {} : { 'aria-describedby': undefined })}
          onCloseAutoFocus={returnFocus}
          onInteractOutside={keepOpenForToasts}
          className={cn('fixed inset-y-0 right-0 z-50 flex w-full flex-col border-l border-line bg-surface shadow-2xl focus:outline-none', width)}
        >
          {/* On a phone the actions wrap under the title: in one row they pushed the title to nothing and
              Next and Close off the screen. */}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b border-line px-4 py-3 sm:px-5">
            <div className="min-w-0 flex-1 basis-40">
              <RDialog.Title className="truncate text-[15px] font-semibold">{title}</RDialog.Title>
              {subtitle && <RDialog.Description className="truncate text-xs text-muted">{subtitle}</RDialog.Description>}
            </div>
            <div className="ml-auto flex flex-wrap items-center justify-end gap-1.5">
              {actions}
              <RDialog.Close asChild>
                <Button variant="ghost" size="sm" icon={<X className="size-4" />} aria-label="Close" />
              </RDialog.Close>
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  )
}

/* ------------------------------------------------------------------ menus */
export function Menu({ trigger, children, align = 'end' }: { trigger: ReactNode; children: ReactNode; align?: 'start' | 'end' }) {
  const content = useRef<HTMLDivElement>(null)
  const onOpenChange = (open: boolean) => {
    closingMenuButton = open ? null : document.getElementById(content.current?.getAttribute('aria-labelledby') ?? '')
  }
  return (
    <RMenu.Root onOpenChange={onOpenChange}>
      <RMenu.Trigger asChild>{trigger}</RMenu.Trigger>
      <RMenu.Portal>
        <RMenu.Content ref={content} onCloseAutoFocus={() => (closingMenuButton = null)} align={align} sideOffset={4} className="z-50 max-h-[70vh] min-w-44 overflow-y-auto rounded-lg border border-line bg-surface p-1 shadow-xl">
          {children}
        </RMenu.Content>
      </RMenu.Portal>
    </RMenu.Root>
  )
}

export function MenuItem({ children, onSelect, icon, danger, disabled }: { children: ReactNode; onSelect?: () => void; icon?: ReactNode; danger?: boolean; disabled?: boolean }) {
  return (
    <RMenu.Item
      disabled={disabled}
      onSelect={onSelect}
      className={cn(
        'flex h-8 cursor-pointer items-center gap-2 rounded-md px-2 text-[13px] outline-none select-none data-[disabled]:opacity-50 data-[highlighted]:bg-surface-2',
        danger && 'text-err',
      )}
    >
      {icon && <span className="text-muted [&>svg]:size-3.5">{icon}</span>}
      {children}
    </RMenu.Item>
  )
}

export function MenuCheckbox({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode }) {
  return (
    <RMenu.CheckboxItem
      checked={checked}
      onCheckedChange={onChange}
      onSelect={(e) => e.preventDefault()}
      className="flex h-7 cursor-pointer items-center gap-2 rounded-md px-2 text-[13px] outline-none select-none data-[highlighted]:bg-surface-2"
    >
      <span className={cn('flex size-3.5 items-center justify-center rounded border', checked ? 'border-accent bg-accent text-accent-fg' : 'border-line-strong')}>
        {checked && <Check className="size-2.5" strokeWidth={3} />}
      </span>
      {children}
    </RMenu.CheckboxItem>
  )
}

export function MenuLabel({ children }: { children: ReactNode }) {
  return <RMenu.Label className="px-2 pt-1.5 pb-1 text-[11px] font-semibold tracking-wide text-faint uppercase">{children}</RMenu.Label>
}

export function MenuSeparator() {
  return <RMenu.Separator className="my-1 h-px bg-line" />
}

/* ------------------------------------------------------------------ toasts + confirm */
interface Toast { id: number; title: ReactNode; tone: Tone }
interface Confirm { title: ReactNode; body?: ReactNode; confirmLabel?: string; /** The button that backs out; name it when "Cancel" could be read as the action itself. */ cancelLabel?: string; danger?: boolean; /** A third way out, between the two: ``run`` and the answer is "no". */ other?: { label: string; run: () => void }; resolve: (v: boolean) => void }
/** ``durationMs``: how long the toast stays; give one with a button in it (Undo) time to be used.
 * Returns a function that closes the toast. */
const FeedbackCtx = createContext<{ toast: (title: ReactNode, tone?: Tone, durationMs?: number) => () => void; confirm: (o: Omit<Confirm, 'resolve'>) => Promise<boolean> } | null>(null)

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const [confirmState, setConfirmState] = useState<Confirm | null>(null)
  const nextId = useRef(1)
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), [])
  const toast = useCallback(
    (title: ReactNode, tone: Tone = 'neutral', durationMs?: number) => {
      const id = nextId.current++
      // Keep at most a handful on screen; errors stay longer so they can be read.
      setToasts((t) => [...t.slice(-3), { id, title, tone }])
      setTimeout(() => dismiss(id), durationMs ?? (tone === 'err' ? 8000 : 3500))
      return () => dismiss(id)
    },
    [dismiss],
  )
  // The open confirmation, so a newer one that replaces it can answer it (as canceled) instead of
  // leaving its caller waiting forever.
  const openConfirm = useRef<Confirm | null>(null)
  const confirm = useCallback(
    (o: Omit<Confirm, 'resolve'>) =>
      new Promise<boolean>((resolve) => {
        openConfirm.current?.resolve(false)
        openConfirm.current = { ...o, resolve }
        setConfirmState(openConfirm.current)
      }),
    [],
  )
  // Stable, so showing a toast or a confirmation doesn't re-render every page that uses feedback.
  const feedback = useMemo(() => ({ toast, confirm }), [toast, confirm])
  const close = (v: boolean) => {
    confirmState?.resolve(v)
    openConfirm.current = null
    setConfirmState(null)
  }
  const other = confirmState?.other
  const cancelOnLeave = useCallback(() => {
    openConfirm.current?.resolve(false)
    openConfirm.current = null
    setConfirmState(null)
  }, [])
  const guards = useRef<LeaveGuard[]>([])
  const registerGuard = useCallback((g: LeaveGuard) => {
    guards.current = [...guards.current, g]
    return () => {
      guards.current = guards.current.filter((x) => x !== g)
    }
  }, [])
  // Blocking needs a data router (the app has one; tests may render without).
  const dataRouter = useContext(UNSAFE_DataRouterContext)
  return (
    <FeedbackCtx value={feedback}>
      <LeaveGuardCtx value={registerGuard}>{children}</LeaveGuardCtx>
      {dataRouter && (
        <>
          <LeaveBlocker guards={guards} confirm={confirm} />
          <CloseOnNavigate open={!!confirmState} onLeave={cancelOnLeave} />
        </>
      )}
      {/* A page with controls along the bottom edge (Chat's message box) raises the toasts above them
          with ``--toast-bottom`` (see ``useToastClearance``). */}
      <div role="status" aria-live="polite" className="pointer-events-none fixed right-4 bottom-[var(--toast-bottom,1rem)] z-[60] flex w-80 max-w-[calc(100vw-32px)] flex-col gap-2">
        {toasts.map((t) => (
          <div key={t.id} data-toast role={t.tone === 'err' ? 'alert' : undefined} className={cn('pointer-events-auto flex items-start gap-2 rounded-lg border py-2.5 pr-2 pl-3.5 text-[13px] shadow-lg', tones[t.tone], 'bg-surface')}>
            <div className="min-w-0 flex-1 break-words">{isolateQuoted(t.title)}</div>
            <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss" className="-mt-0.5 shrink-0 rounded p-0.5 opacity-60 hover:opacity-100 focus-visible:outline-2 focus-visible:outline-accent">
              <X className="size-3.5" />
            </button>
          </div>
        ))}
      </div>
      <Dialog
        open={!!confirmState}
        onOpenChange={(v) => !v && close(false)}
        title={confirmState?.title ?? ''}
        footer={
          <>
            {/* Destructive confirmations start on Cancel, so Enter never deletes by accident. ``data-autofocus``
                as well: over another dialog or the result drawer, autoFocus alone is lost (see Dialog). */}
            <Button onClick={() => close(false)} autoFocus={!!confirmState?.danger} data-autofocus={confirmState?.danger ? '' : undefined}>
              {confirmState?.cancelLabel ?? 'Cancel'}
            </Button>
            {other && (
              <Button
                onClick={() => {
                  close(false)
                  other.run()
                }}
              >
                {other.label}
              </Button>
            )}
            <Button variant={confirmState?.danger ? 'danger' : 'primary'} onClick={() => close(true)} autoFocus={!confirmState?.danger} data-autofocus={confirmState?.danger ? undefined : ''}>
              {confirmState?.confirmLabel ?? 'Confirm'}
            </Button>
          </>
        }
      >
        <div className="text-[13px] text-muted">{isolateQuoted(confirmState?.body)}</div>
      </Dialog>
    </FeedbackCtx>
  )
}

/**
 * Keeps toasts clear of an element along the bottom of the window (e.g. a message box with its Send
 * button): while mounted, toasts sit above it.
 */
export function useToastClearance(ref: { current: HTMLElement | null }) {
  useEffect(() => {
    const el = ref.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const root = document.documentElement
    const update = () => root.style.setProperty('--toast-bottom', `${Math.max(16, window.innerHeight - el.getBoundingClientRect().top + 8)}px`)
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    window.addEventListener('resize', update)
    return () => {
      ro.disconnect()
      window.removeEventListener('resize', update)
      root.style.removeProperty('--toast-bottom')
    }
  }, [ref])
}

export function useFeedback() {
  const ctx = useContext(FeedbackCtx)
  if (!ctx) throw new Error('FeedbackProvider missing')
  return ctx
}

/** The header cell of a plain table, as ``DataTable`` draws its own. A variable name (``{{animal}}``) is
 * case-sensitive, so it is never set in capitals. */
export function Th({ align = 'left', className, children, ...props }: Omit<ThHTMLAttributes<HTMLTableCellElement>, 'align'> & { align?: 'left' | 'right' | 'center' }) {
  const variable = typeof children === 'string' && children.startsWith('{{')
  return (
    <th
      {...props}
      className={cn(
        'bg-surface-2 px-3 py-2 text-[11px] font-semibold tracking-wide whitespace-nowrap text-muted uppercase',
        align === 'right' ? 'text-right' : align === 'center' ? 'text-center' : 'text-left',
        variable && 'font-mono tracking-normal normal-case',
        className,
      )}
    >
      {children}
    </th>
  )
}
