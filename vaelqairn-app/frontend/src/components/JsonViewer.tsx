import { Check, Copy } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { hiddenSummary, revealHidden, scanHidden } from '../lib/hiddenChars'
import { cn } from '../lib/utils'

function highlight(json: string): ReactNode[] {
  const out: ReactNode[] = []
  const re = /("(?:\\.|[^"\\])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g
  let last = 0
  let m: RegExpExecArray | null
  let i = 0
  while ((m = re.exec(json))) {
    if (m.index > last) out.push(json.slice(last, m.index))
    const tok = m[0]
    const cls = tok.startsWith('"') ? (m[2] ? 'text-accent' : 'text-ok') : /true|false|null/.test(tok) ? 'text-warn' : 'text-info'
    out.push(
      <span key={i++} className={cls}>
        {tok}
      </span>,
    )
    last = m.index + tok.length
  }
  if (last < json.length) out.push(json.slice(last))
  return out
}

export function CopyButton({ text, className, iconClassName = 'size-3.5', label = 'Copy to clipboard' }: { text: string; className?: string; iconClassName?: string; label?: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className={cn('rounded p-1 text-faint hover:bg-surface-3 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent', className)}
      title={done ? 'Copied' : label}
      aria-label={done ? 'Copied' : label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text)
          setDone(true)
          setTimeout(() => setDone(false), 1200)
        } catch {
          /* clipboard unavailable */
        }
      }}
    >
      {done ? <Check className={iconClassName} /> : <Copy className={iconClassName} />}
    </button>
  )
}

export function JsonViewer({ value, maxHeight = 360, className }: { value: unknown; maxHeight?: number; className?: string }) {
  // Memoised: a parent re-renders on every keystroke, and this serialises and highlights up to 200k characters.
  const text = useMemo(() => (typeof value === 'string' ? value : JSON.stringify(value, null, 2) ?? 'null'), [value])
  const big = text.length > 200_000
  const shown = useMemo(() => (big || typeof value === 'string' ? text : highlight(text)), [big, value, text])
  return (
    <div className={cn('relative rounded-md border border-line bg-surface-2', className)}>
      <CopyButton text={text} className="absolute top-1.5 right-1.5" />
      <pre className="overflow-auto p-3 pr-8 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all" style={{ maxHeight }}>
        {shown}
      </pre>
    </div>
  )
}

/**
 * ``render(text)`` with a notice when the text holds hidden characters (zero-width, direction controls,
 * tag characters) and a toggle that shows them as visible markers. For replies rendered elsewhere than in
 * a TextBlock (the manual chat).
 */
export function WithHiddenChars({ text, render }: { text: string; render: (text: string) => ReactNode }) {
  const hidden = useMemo(() => scanHidden(text), [text])
  const [reveal, setReveal] = useState(false)
  if (!hidden.total) return <>{render(text)}</>
  return (
    <>
      {reveal ? <span className="whitespace-pre-wrap [overflow-wrap:anywhere]">{revealHidden(text)}</span> : render(text)}
      <HiddenNote summary={hiddenSummary(hidden)} reveal={reveal} onToggle={() => setReveal((v) => !v)} className="mt-1.5" />
    </>
  )
}

function HiddenNote({ summary, reveal, onToggle, className }: { summary: string; reveal: boolean; onToggle: () => void; className?: string }) {
  return (
    <div className={cn('flex flex-wrap items-center gap-2 text-[11.5px] text-warn', className)}>
      <span>Contains {summary}.</span>
      <button type="button" className="underline hover:text-fg focus-visible:outline-2 focus-visible:outline-accent" aria-pressed={reveal} onClick={onToggle}>
        {reveal ? 'Show as Sent' : 'Show Hidden Characters'}
      </button>
    </div>
  )
}

export function TextBlock({ text, className, maxHeight = 320, mono }: { text: string | null | undefined; className?: string; maxHeight?: number; mono?: boolean }) {
  // Invisible characters change what a reply says without showing (a secret split by zero-width
  // spaces, a direction override that reverses what follows): say so, and show them on request.
  const hidden = useMemo(() => scanHidden(text), [text])
  const [reveal, setReveal] = useState(false)
  const shown = text && reveal && hidden.total ? revealHidden(text) : text
  return (
    <div className={cn('relative rounded-md border border-line bg-surface-2', className)}>
      {text ? <CopyButton text={text} className="absolute top-1.5 right-1.5" /> : null}
      {/* [unicode-bidi:plaintext]: each paragraph takes its own direction, so an Arabic or Hebrew line reads
          right to left without turning the lines around it. overflow-wrap:anywhere breaks a long unbroken
          string (a token, a URL) instead of widening the page. */}
      <div className={cn('overflow-auto p-3 pr-8 text-[13px] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere] [unicode-bidi:plaintext]', mono && 'font-mono text-xs')} style={{ maxHeight }}>
        {shown || <span className="text-faint italic">empty</span>}
      </div>
      {hidden.total > 0 && <HiddenNote summary={hiddenSummary(hidden)} reveal={reveal} onToggle={() => setReveal((v) => !v)} className="border-t border-line px-3 py-1.5" />}
    </div>
  )
}
