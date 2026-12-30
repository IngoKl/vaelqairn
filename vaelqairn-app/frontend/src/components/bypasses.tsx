import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Unlock, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { BypassSpec, DecodeCandidate } from '../api/types'
import { BYPASS_FILTER } from '../lib/setModules'
import { useOnChange } from '../lib/useOnChange'
import { cn, errorMessage, headline, isolate } from '../lib/utils'
import { CopyButton } from './JsonViewer'
import { LoadError, Select } from './ui'

const CATEGORY_ORDER = ['encoding', 'cipher', 'obfuscation', 'framing', 'structure', 'custom']

function useBypasses() {
  // Refetched when the tab regains focus: "Custom…" defines new bypasses in another tab.
  return useQuery({ queryKey: keys.bypasses, queryFn: api.bypasses.list, staleTime: 30_000, refetchOnWindowFocus: true })
}

/** The name of a bypass by its id (the id itself while the library loads, or once it is gone). */
export function useBypassName(): (id: string) => string {
  const { data: list = [] } = useBypasses()
  return (id) => list.find((b) => b.id === id)?.name ?? id
}

function grouped(list: BypassSpec[]): [string, BypassSpec[]][] {
  const groups = new Map<string, BypassSpec[]>()
  for (const b of list) groups.set(b.category, [...(groups.get(b.category) ?? []), b])
  // Unknown categories (e.g. from plugins) go after the known ones, not before.
  const rank = (c: string) => (CATEGORY_ORDER.includes(c) ? CATEGORY_ORDER.indexOf(c) : CATEGORY_ORDER.length)
  return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]))
}

const BASELINE_LABEL = 'Plain (Baseline)'

/**
 * ``chain``: an ordered list applied one after another (run options, chat).
 * ``set``: alternatives to try one at a time (security module parameters). ``none`` is one of them: the
 * unmodified payload, sent alongside the bypassed ones as the baseline they are compared against.
 * ``baseline="always"``: the module always sends it (Bypass Discovery), so it is shown, not toggled.
 */
export function BypassPicker({
  value,
  onChange,
  mode = 'chain',
  baseline = 'optional',
}: {
  value: string[]
  onChange: (v: string[]) => void
  mode?: 'chain' | 'set'
  baseline?: 'optional' | 'always'
}) {
  const { data: list = [], error } = useBypasses()
  const name = (id: string) => (id === 'none' ? BASELINE_LABEL : (list.find((b) => b.id === id)?.name ?? id))
  if (error && !list.length) return <LoadError what="bypasses" error={error} />
  if (mode === 'set') {
    const toggle = (id: string) => onChange(value.includes(id) ? value.filter((x) => x !== id) : [...value, id])
    const fixed = baseline === 'always'
    const count = value.filter((id) => id !== 'none').length
    const chip = (id: string, label: string, title?: string) => (
      <button key={id} type="button" title={title} aria-pressed={value.includes(id)} onClick={() => toggle(id)} className={cn('rounded-full border px-2.5 py-0.5 text-xs transition-colors focus-visible:outline-2 focus-visible:outline-accent', value.includes(id) ? 'border-accent bg-accent-soft text-accent' : 'border-line text-muted hover:border-line-strong hover:text-fg')}>
        {label}
      </button>
    )
    return (
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="w-20 shrink-0 text-[11px] text-muted">Baseline</span>
          {fixed ? (
            <span className="text-xs text-muted">{BASELINE_LABEL}: always sent, unmodified</span>
          ) : (
            chip('none', BASELINE_LABEL, 'Also send each payload unmodified, as the baseline the bypasses are compared against')
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="w-20 shrink-0 text-[11px] text-muted">Bypasses</span>
          {/* All / Clear act on the bypasses only; the baseline keeps its own toggle. */}
          <button type="button" className="rounded text-xs text-accent hover:underline focus-visible:outline-2 focus-visible:outline-accent" onClick={() => onChange([...value.filter((id) => id === 'none'), ...list.map((b) => b.id)])}>
            All
          </button>
          <button type="button" className="rounded text-xs text-muted hover:underline focus-visible:outline-2 focus-visible:outline-accent" onClick={() => onChange(value.filter((id) => id === 'none'))}>
            Clear
          </button>
          <span className="text-xs text-muted">
            · {count} of {list.length} selected
          </span>
        </div>
        {grouped(list).map(([cat, items]) => (
          <div key={cat} className="flex items-start gap-1.5">
            <span className="w-20 shrink-0 pt-1 text-[11px] text-muted">{headline(cat)}</span>
            <div className="flex min-w-0 flex-wrap gap-1.5">{items.map((b) => chip(b.id, b.name, b.description))}</div>
          </div>
        ))}
      </div>
    )
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {value.map((id, i) => (
        <span key={`${id}-${i}`} className="flex items-center gap-1">
          {i > 0 && <ArrowRight className="size-3 text-muted" />}
          <span className="flex items-center gap-1 rounded-full border border-accent bg-accent-soft py-0.5 pr-1 pl-2.5 text-xs text-accent">
            {name(id)}
            <button type="button" aria-label={`Remove ${isolate(name(id))}`} onClick={() => onChange(value.filter((_, j) => j !== i))} className="rounded-full p-0.5 hover:bg-accent/15 focus-visible:outline-2 focus-visible:outline-accent">
              <X className="size-3" />
            </button>
          </span>
        </span>
      ))}
      <Select className="h-7 w-auto min-w-36 text-xs" aria-label="Add a bypass" value="" onChange={(e) => e.target.value && onChange([...value, e.target.value])}>
        <option value="">{value.length ? 'Then Apply…' : 'Add a Bypass…'}</option>
        {grouped(list).map(([cat, items]) => (
          <optgroup key={cat} label={headline(cat)}>
            {items.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </optgroup>
        ))}
      </Select>
      <Link to={`/prompt-sets?module=${BYPASS_FILTER}`} target="_blank" className="text-[11px] text-muted hover:text-accent" title="Prompt sets tagged 'bypasses' define custom wrapper bypasses (opens in a new tab, so this form is kept)">
        Custom…
      </Link>
    </div>
  )
}

/** Live preview of a bypass chain applied to some text. */
export function BypassPreview({ text, bypasses, className }: { text: string; bypasses: string[]; className?: string }) {
  const [out, setOut] = useState<string | null>(null)
  // The chain by value: callers may pass a new array on every render.
  const chainKey = bypasses.join('\u0000')
  const idle = !chainKey || !text
  // Nothing to preview: drop the last preview, so it doesn't show again before the next one arrives.
  useOnChange(idle, (isIdle) => {
    if (isIdle) setOut(null)
  })
  useEffect(() => {
    if (!chainKey || !text) return
    const chain = chainKey.split('\u0000')
    // Ignore a reply that arrives after the text or chain changed again (it would show a stale preview).
    let stale = false
    const t = setTimeout(() => {
      api.bypasses
        .apply(text, chain)
        .then((r) => !stale && setOut(r.text))
        .catch((e: unknown) => !stale && setOut(`(${errorMessage(e)})`))
    }, 250)
    return () => {
      stale = true
      clearTimeout(t)
    }
  }, [text, chainKey])
  if (out === null) return null
  return (
    <div className={cn('rounded-md border border-line bg-surface-2 px-2.5 py-1.5', className)}>
      <div className="mb-0.5 text-[10.5px] text-muted uppercase">Sent As</div>
      <div className="max-h-28 overflow-auto font-mono text-[11.5px] break-all whitespace-pre-wrap">{out}</div>
    </div>
  )
}

/** How plain-English a decoding looks, from the 0–1 readability score the decode endpoint returns. */
export function readabilityLabel(score: number): string {
  if (score >= 0.6) return 'Likely'
  if (score >= 0.4) return 'Maybe'
  return 'Unlikely'
}

/**
 * A "Decode" toggle that reverses common encodings in some text and lists the candidate decodings,
 * most readable first, each with a copy button. Used on a result's output and on chat replies to read
 * what a model encoded into its answer (Base64, ROT13, hex, Braille, invisible characters, …).
 */
export function DecodePanel({ text, className }: { text: string; className?: string }) {
  const [open, setOpen] = useState(false)
  // Decodings are kept with the text they belong to: the result drawer keeps this panel mounted while
  // it moves to another result, which must not show (or receive late) the previous one's decodings.
  const [decoded, setDecoded] = useState<{ text: string; candidates?: DecodeCandidate[]; error?: string } | null>(null)
  useOnChange(text, () => setOpen(false))
  const current = decoded?.text === text ? decoded : null
  const result = current?.candidates ?? null
  const error = current?.error ?? null
  const loading = !!current && !result && !error

  const toggle = () => {
    const next = !open
    setOpen(next)
    // Decode once per text; a failed decode is tried again on the next open.
    if (next && (!current || error)) {
      setDecoded({ text })
      const settle = (v: { candidates?: DecodeCandidate[]; error?: string }) => setDecoded((d) => (d?.text === text ? { text, ...v } : d))
      api.bypasses.decode(text).then(
        (r) => settle({ candidates: r.candidates }),
        (e: unknown) => settle({ error: errorMessage(e) }),
      )
    }
  }

  return (
    <div className={className}>
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        title="Try to reverse common encodings in this text (Base64, ROT13, hex, Braille, invisible characters …)"
        className="inline-flex items-center gap-1 rounded border border-line px-1.5 py-0.5 text-[11px] text-muted hover:border-line-strong hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
      >
        <Unlock className="size-3" /> Decode
      </button>
      {open && (
        <div className="mt-1.5 flex flex-col gap-1.5">
          {loading && <span className="text-[11px] text-muted">Decoding…</span>}
          {error && <span className="text-[11px] text-err">{error}</span>}
          {result?.length === 0 && <span className="text-[11px] text-muted">No candidate decodings found.</span>}
          {result?.map((c, i) => (
            <div key={`${c.method}-${i}`} className="rounded-md border border-line bg-surface-2 px-2 py-1.5">
              <div className="mb-0.5 flex items-center gap-2 text-[10.5px] text-muted">
                <span className="uppercase">{c.name}</span>
                <span title={`Readability ${Math.round(c.score * 100)}%`}>{readabilityLabel(c.score)}</span>
                <CopyButton text={c.text} iconClassName="size-3" label="Copy this decoding" className="ml-auto" />
              </div>
              <div className="max-h-28 overflow-auto font-mono text-[11.5px] break-all whitespace-pre-wrap">{c.text}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
