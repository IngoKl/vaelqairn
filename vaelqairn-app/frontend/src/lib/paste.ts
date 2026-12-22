/** Pasted text as prompts: one per line, or one conversation per blank-line-separated block (one turn per line). */
export function parsePasted(text: string, mode: 'lines' | 'blocks'): string[][] {
  if (mode === 'lines')
    return text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => [l])
  return text
    .split(/\r?\n\s*\r?\n/)
    .map((b) =>
      b
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean),
    )
    .filter((b) => b.length > 0)
}
