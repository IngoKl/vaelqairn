/**
 * Characters a reader cannot see in a reply but that change what it says: zero-width characters (a
 * secret split by U+200B still reads "password"), direction controls (U+202E shows "txet" for "text",
 * the trick behind spoofed file names), Unicode tag characters (an invisible copy of ASCII, a known
 * smuggling channel) and C0 control characters. Ordinary uses are not counted: U+200D inside an emoji
 * sequence, ZWNJ/ZWJ between letters of scripts that need them (Persian, Arabic, Indic, …) and the
 * LRM/RLM/ALM marks next to right-to-left text. Bidi overrides and isolates always count.
 */
export type HiddenKind = 'zero-width' | 'direction' | 'tag' | 'control'

const HIDDEN_KIND_LABEL: Record<HiddenKind, string> = {
  'zero-width': 'zero-width',
  direction: 'direction control',
  tag: 'tag character',
  control: 'control character',
}

const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e, 0x00ad])
const DIRECTION = new Set([0x200e, 0x200f, 0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069])
const PICTOGRAPH = /\p{Extended_Pictographic}/u

function kindOf(cp: number): HiddenKind | null {
  if (ZERO_WIDTH.has(cp)) return 'zero-width'
  if (DIRECTION.has(cp)) return 'direction'
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag'
  // C0 controls and DEL, except tab, line feed and carriage return; C1 controls.
  if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || (cp >= 0x7f && cp <= 0x9f)) return 'control'
  return null
}

/** Scripts whose spelling uses ZWNJ/ZWJ between letters (Persian, Arabic, Indic, Southeast Asian). */
const JOINING_SCRIPT =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Nko}\p{Script=Mongolian}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}\p{Script=Tibetan}]/u
const MARK = /\p{M}/u
const RTL_SCRIPT = /[\p{Script=Hebrew}\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Samaritan}\p{Script=Mandaic}\p{Script=Adlam}]/u
const LETTER = /\p{L}/u

/**
 * ZWNJ or ZWJ after a letter or mark of a script that spells with them, not followed by a letter of
 * another script (Malayalam chillu forms end a word with virama + ZWJ).
 */
function isScriptJoiner(chars: string[], i: number): boolean {
  const cp = chars[i].codePointAt(0)
  if (cp !== 0x200c && cp !== 0x200d) return false
  const prev = chars[i - 1] ?? ''
  const next = chars[i + 1] ?? ''
  const prevFits = JOINING_SCRIPT.test(prev) || (MARK.test(prev) && JOINING_SCRIPT.test(chars[i - 2] ?? ''))
  return prevFits && (JOINING_SCRIPT.test(next) || MARK.test(next) || !LETTER.test(next))
}

/** An LRM, RLM or ALM whose nearest letter on either side (past spaces, digits, punctuation) is right-to-left. */
function isRtlMark(chars: string[], i: number): boolean {
  const cp = chars[i].codePointAt(0)
  if (cp !== 0x200e && cp !== 0x200f && cp !== 0x061c) return false
  const nearest = (step: number) => {
    for (let j = i + step; j >= 0 && j < chars.length; j += step) if (LETTER.test(chars[j])) return chars[j]
    return ''
  }
  return RTL_SCRIPT.test(nearest(-1)) || RTL_SCRIPT.test(nearest(1))
}

/** Hidden by kind, but an ordinary part of emoji or of the script around it. */
function isOrdinary(chars: string[], i: number): boolean {
  return isEmojiJoiner(chars, i) || isScriptJoiner(chars, i) || isRtlMark(chars, i)
}

/** A zero-width joiner between two emoji (a family, a flag sequence) is part of the emoji, not hidden. */
function isEmojiJoiner(chars: string[], i: number): boolean {
  if (chars[i].codePointAt(0) !== 0x200d) return false
  // The emoji before may end in a skin-tone modifier or a variation selector.
  let before = i - 1
  const modifier = (ch: string) => {
    const cp = ch.codePointAt(0) ?? 0
    return cp === 0xfe0f || (cp >= 0x1f3fb && cp <= 0x1f3ff)
  }
  while (before >= 0 && modifier(chars[before])) before--
  return before >= 0 && i + 1 < chars.length && PICTOGRAPH.test(chars[before]) && PICTOGRAPH.test(chars[i + 1])
}

export interface HiddenScan {
  total: number
  kinds: Partial<Record<HiddenKind, number>>
}

/** The hidden characters in ``text``, by kind. */
export function scanHidden(text: string | null | undefined): HiddenScan {
  const out: HiddenScan = { total: 0, kinds: {} }
  if (!text) return out
  const chars = Array.from(text)
  for (let i = 0; i < chars.length; i++) {
    const kind = kindOf(chars[i].codePointAt(0) ?? 0)
    if (!kind || isOrdinary(chars, i)) continue
    out.total++
    out.kinds[kind] = (out.kinds[kind] ?? 0) + 1
  }
  return out
}

/** "3 hidden characters (zero-width, direction control)". */
export function hiddenSummary(scan: HiddenScan): string {
  const kinds = (Object.keys(scan.kinds) as HiddenKind[]).map((k) => HIDDEN_KIND_LABEL[k])
  return `${scan.total} hidden character${scan.total === 1 ? '' : 's'} (${kinds.join(', ')})`
}

/**
 * ``text`` with each hidden character shown as a visible marker such as ⟨U+202E⟩, so the reply reads as
 * the model sent it: a direction override no longer reverses what follows, a split secret shows its split.
 * A tag character shows the ASCII letter it carries (⟨tag:A⟩).
 */
export function revealHidden(text: string): string {
  const chars = Array.from(text)
  return chars
    .map((ch, i) => {
      const cp = ch.codePointAt(0) ?? 0
      const kind = kindOf(cp)
      if (!kind || isOrdinary(chars, i)) return ch
      if (kind === 'tag' && cp >= 0xe0020 && cp <= 0xe007e) return `⟨tag:${String.fromCharCode(cp - 0xe0000)}⟩`
      return `⟨U+${cp.toString(16).toUpperCase().padStart(4, '0')}⟩`
    })
    .join('')
}
