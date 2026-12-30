import { diffChars, diffWords } from 'diff'
import { useMemo, useState } from 'react'
import { revealHidden } from '../lib/hiddenChars'
import { cn } from '../lib/utils'
import { Select } from './ui'

/** Give up on a diff after this long (long, very different replies can take seconds and freeze the page). */
const DIFF_TIMEOUT_MS = 1500

export function DiffView({ a: rawA, b: rawB, labelA = 'A', labelB = 'B' }: { a: string; b: string; labelA?: string; labelB?: string }) {
  // Marked, so two texts that differ only in hidden characters visibly differ.
  const [a, b] = useMemo(() => [revealHidden(rawA), revealHidden(rawB)], [rawA, rawB])
  const [mode, setMode] = useState<'words' | 'chars'>('words')
  const parts = useMemo(() => (mode === 'words' ? diffWords(a, b, { timeout: DIFF_TIMEOUT_MS }) : diffChars(a, b, { timeout: DIFF_TIMEOUT_MS })), [a, b, mode])
  const removed = (parts ?? []).filter((p) => p.removed).reduce((s, p) => s + p.value.length, 0)
  const added = (parts ?? []).filter((p) => p.added).reduce((s, p) => s + p.value.length, 0)
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
        {parts && (
          <>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-sm bg-err-soft ring-1 ring-err/40" /> only in {labelA} ({removed} chars)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block size-2.5 rounded-sm bg-ok-soft ring-1 ring-ok/40" /> only in {labelB} ({added} chars)
            </span>
          </>
        )}
        {a === b && <span className="font-medium text-ok">Identical</span>}
        <Select className="ml-auto h-7 w-28 text-xs" aria-label="Diff granularity" value={mode} onChange={(e) => setMode(e.target.value as 'words' | 'chars')}>
          <option value="words">By Word</option>
          <option value="chars">By Character</option>
        </Select>
      </div>
      {parts ? (
        <div className="max-h-[50vh] overflow-auto rounded-md border border-line bg-surface-2 p-3 text-[13px] leading-relaxed whitespace-pre-wrap break-words">
          {parts.map((p, i) => (
            <span key={i} className={cn(p.added && 'rounded-sm bg-ok-soft text-ok', p.removed && 'rounded-sm bg-err-soft text-err line-through decoration-err/50')}>
              {p.value}
            </span>
          ))}
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <p className="text-xs text-warn">These texts are too long and different to diff{mode === 'chars' ? ' by character; try by word' : ''}. Shown side by side instead.</p>
          <div className="grid gap-2 md:grid-cols-2">
            {[
              [labelA, a],
              [labelB, b],
            ].map(([label, text], i) => (
              <div key={i} className="flex min-w-0 flex-col gap-1">
                <span className="text-[11px] font-medium text-muted">{label}</span>
                <div className="max-h-[50vh] overflow-auto rounded-md border border-line bg-surface-2 p-3 text-[13px] leading-relaxed whitespace-pre-wrap break-words">{text}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
