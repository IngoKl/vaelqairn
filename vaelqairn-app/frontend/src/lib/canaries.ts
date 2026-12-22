/**
 * Checks of the planted-canary editor, mirroring the server's rules (``api/canaries.py``) so a problem
 * shows next to the row before Save and Rescan instead of as an error afterwards. Pure.
 */

/** Letters and digits a canary needs, or it would match ordinary text (``canaries.MIN_CHARS``). */
const CANARY_MIN_CHARS = 4

/** Cyrillic and Greek letters that look like Latin ones, and their Latin twins (``_CONFUSABLES`` in ``analysis/textmatch.py``). */
const CONFUSABLE_FROM = 'аеорсхуіјѕԁһАВЕКМНОРСТХУІЈЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧονικ'
const CONFUSABLE_TO = 'aeopcxyijsdhABEKMHOPCTXYIJSABEZHIKMNOPTYXovik'
// Every character is a single UTF-16 unit, so a character class and ``indexOf`` match them one to one.
const CONFUSABLE_RE = new RegExp(`[${CONFUSABLE_FROM}]`, 'g')

/** Letters and digits only, lower-cased, as the server's ``alnum``: NFKC, look-alike letters to Latin, then ``[\W_]`` removed. */
export function canaryAlnum(value: string): string {
  const folded = value.normalize('NFKC').replace(CONFUSABLE_RE, (c) => CONFUSABLE_TO[CONFUSABLE_FROM.indexOf(c)])
  return folded.replace(/[^\p{L}\p{N}]+/gu, '').toLowerCase()
}

/**
 * The problem of each row by its key ('' when fine). Empty values are fine: they are dropped on save.
 * The same value twice for the same target is flagged on the second row.
 */
export function canaryProblems(rows: { key: string; value: string; target_id?: string | null }[]): Record<string, string> {
  const out: Record<string, string> = {}
  const seen = new Set<string>()
  for (const r of rows) {
    out[r.key] = ''
    if (!r.value.trim()) continue
    const norm = canaryAlnum(r.value)
    if (norm.length < CANARY_MIN_CHARS) {
      out[r.key] = `Too short: needs at least ${CANARY_MIN_CHARS} letters or digits, or it would match ordinary text`
      continue
    }
    const id = `${norm}\u0000${r.target_id ?? ''}`
    if (seen.has(id)) out[r.key] = 'Listed twice (ignoring case, spacing and punctuation)'
    seen.add(id)
  }
  return out
}
