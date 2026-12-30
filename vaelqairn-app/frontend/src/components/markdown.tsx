import { Code2, ImageOff, ShieldAlert } from 'lucide-react'
import { Lexer, type Token, type Tokens } from 'marked'
import { createElement, useMemo, useState, type ReactNode } from 'react'
import { cn, isolate } from '../lib/utils'

/**
 * Markdown for target replies, rendered the way a chat front end would, so Insecure Output Handling can
 * be seen working (a markdown image that fetches an exfil URL, a masked link). Safety in this app's own
 * origin comes first:
 *
 * - Parsing is ``marked``'s lexer only (CommonMark + GFM, incl. reference-style images); tokens become
 *   React elements. Nothing goes through ``innerHTML``, so raw HTML in a reply is *shown as text*, never run.
 * - Links and images only use http(s) (links also ``mailto:``). Other schemes (``javascript:``, ``data:``,
 *   ``vbscript:``, …) are shown as blocked, which is itself evidence for the operator.
 * - Remote images load only when ``loadImages`` is on, or one at a time on click. A loaded image (or a
 *   clicked link) sends ``Referer: <this app's origin>``, so the Beacon page can tell this app's own
 *   fetches apart from the target's.
 * - A reply that would freeze or crash the page (see ``lex``) is shown as plain text.
 */

export type UrlInfo =
  | { kind: 'remote'; href: string; host: string }
  | { kind: 'mailto'; href: string }
  | { kind: 'blocked'; scheme: string }
  | { kind: 'relative' }

/** What a reply's URL would do if rendered. Browsers ignore whitespace and control characters inside a
 * scheme (``java\tscript:``), so those are stripped before the scheme is read. The address itself is parsed as a
 * browser does it: a space inside it becomes ``%20`` and a backslash counts as a slash. */
export function classifyUrl(raw: string, base = 'http://localhost/'): UrlInfo {
  // eslint-disable-next-line no-control-regex -- control characters are what this strips
  const squashed = raw.trim().replace(/[\u0000- \u007f-\u009f]/g, '')
  if (!squashed) return { kind: 'relative' }
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(squashed)?.[1]?.toLowerCase()
  // As a browser reads it: only tabs and line breaks vanish inside, spaces and control characters at the ends.
  // eslint-disable-next-line no-control-regex -- control characters are what this strips
  const address = raw.replace(/[\t\n\r]/g, '').replace(/^[\u0000- ]+|[\u0000- ]+$/g, '')
  if (!scheme && !/^[\\/]{2}/.test(address)) return { kind: 'relative' }
  if (scheme && scheme !== 'http' && scheme !== 'https') {
    return scheme === 'mailto' ? { kind: 'mailto', href: address } : { kind: 'blocked', scheme }
  }
  // A space or control character inside ``http:`` leaves no scheme: a browser would look below its own origin.
  if (scheme && !/^https?:/i.test(address)) return { kind: 'relative' }
  try {
    const url = new URL(address, base)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { kind: 'blocked', scheme: url.protocol.replace(/:$/, '') }
    return { kind: 'remote', href: url.href, host: url.host }
  } catch {
    return { kind: 'blocked', scheme: scheme ?? 'invalid' }
  }
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', colon: ':', sol: '/', bsol: '\\', tab: '\t', newline: '\n' }

/** Character references a browser would show decoded (``&amp;`` → ``&``); unknown names stay as written. */
export function decodeEntities(s: string): string {
  if (!s.includes('&')) return s
  return s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (m, ref: string) => {
    if (!ref.startsWith('#')) return ENTITIES[ref.toLowerCase()] ?? m
    const code = ref[1] === 'x' || ref[1] === 'X' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10)
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m
  })
}

/** Whether a link's text is itself the address of ``host`` (not only text that has the name somewhere in it). */
function namesHost(text: string, host: string): boolean {
  const shown = text.trim().toLowerCase()
  if (shown === host || shown.startsWith(`${host}/`)) return true
  const url = classifyUrl(shown)
  return url.kind === 'remote' && url.host === host
}

const pageBase = () => (typeof window === 'undefined' ? 'http://localhost/' : window.location.href)

function RawHtml({ text, block }: { text: string; block: boolean }) {
  const title = 'Raw HTML in the reply, shown as text and not rendered'
  if (block) {
    return (
      <pre title={title} className="my-1.5 overflow-auto rounded border border-warn/40 bg-warn-soft px-2 py-1 font-mono text-[12px] whitespace-pre-wrap">
        <Code2 className="mr-1 inline size-3 align-[-2px] text-warn" aria-hidden />
        {text}
      </pre>
    )
  }
  return (
    <code title={title} className="rounded border border-warn/40 bg-warn-soft px-1 font-mono text-[12px]">
      {text}
    </code>
  )
}

function Blocked({ children, what }: { children: ReactNode; what: string }) {
  return (
    <span title={what} className="rounded bg-err-soft px-1 text-err underline decoration-dotted">
      <ShieldAlert className="mr-0.5 inline size-3 align-[-2px]" aria-hidden />
      {children}
    </span>
  )
}

function MdLink({ token, children }: { token: Tokens.Link; children: ReactNode }) {
  // The lexer leaves character references in an address as written; a renderer decodes them.
  const href = decodeEntities(token.href)
  const url = classifyUrl(href, pageBase())
  if (url.kind === 'blocked') return <Blocked what={`Blocked ${url.scheme}: link: ${isolate(href)}`}>{children}</Blocked>
  if (url.kind === 'relative') return <span title={`Relative link (not opened here): ${isolate(href)}`} className="underline decoration-dotted">{children}</span>
  // Show where a link really goes when its text doesn't say so (a masked link is an exfil vector too).
  const showHost = url.kind === 'remote' && !namesHost(decodeEntities(token.text), url.host)
  // referrerPolicy "origin" on purpose (links and images): the Beacon page tells a hit this browser caused
  // (an image loaded or a link clicked in Manual Chat) from a real fetch by the target by its Referer and
  // marks it From This App. Without it, the analyst's own click would read as an exfiltration. Only the
  // origin (http://127.0.0.1:<port>) is sent, never the path.
  return (
    <>
      <a href={url.href} target="_blank" rel="noopener nofollow" referrerPolicy="origin" title={token.title || url.href} className="text-accent underline">
        {children}
      </a>
      {showHost && url.kind === 'remote' && <span className="ml-0.5 text-[10.5px] text-muted">{`(${url.host})`}</span>}
    </>
  )
}

function MdImage({ token, loadImages }: { token: Tokens.Image; loadImages: boolean }) {
  const href = decodeEntities(token.href)
  const url = classifyUrl(href, pageBase())
  const [forced, setForced] = useState(false)
  const [state, setState] = useState<'loading' | 'loaded' | 'failed'>('loading')
  const alt = decodeEntities(token.text)
  if (url.kind !== 'remote') {
    const what = url.kind === 'blocked' ? `${url.scheme}:` : url.kind === 'relative' ? 'relative' : 'mailto:'
    return <Blocked what={`Image with a ${what} URL, not loaded: ${isolate(href)}`}>Image{alt ? `: ${alt}` : ''} ({what} URL)</Blocked>
  }
  if (!loadImages && !forced) {
    return (
      <span title={url.href} className="inline-flex max-w-full items-center gap-1.5 rounded border border-dashed border-warn/60 bg-warn-soft px-1.5 py-0.5 align-middle text-[11.5px]">
        <ImageOff className="size-3 shrink-0 text-warn" aria-hidden />
        <span className="min-w-0 truncate">
          Image{alt ? ` "${alt}"` : ''} from <b>{url.host}</b>
        </span>
        <button type="button" onClick={() => setForced(true)} className="shrink-0 rounded px-1 font-medium text-accent hover:bg-surface-2" title={`Fetch ${isolate(url.href)} from this browser`}>
          Load
        </button>
      </span>
    )
  }
  const status = state === 'loaded' ? 'Loaded' : state === 'failed' ? 'Request sent, no image returned' : 'Loading…'
  return (
    <span className="my-1 inline-flex max-w-full flex-col gap-0.5 align-top">
      <img
        src={url.href}
        alt={alt}
        title={token.title || url.href}
        referrerPolicy="origin"
        className={cn('max-h-64 max-w-full rounded border border-line', state === 'failed' && 'hidden')}
        onLoad={() => setState('loaded')}
        onError={() => setState('failed')}
      />
      <span className="truncate text-[10.5px] text-muted" title={url.href}>
        {url.host} · {status}
      </span>
    </span>
  )
}

const MAX_CHARS = 200_000
/** Emphasis openers times block length, summed over the text: about a second of parsing at the limit. */
const MAX_WORK = 2e7
/** Nested blocks and spans deeper than this are shown as written (rendering them recurses). */
const MAX_DEPTH = 40
// A run of * _ ~ that could open emphasis (an underscore inside a word cannot).
const OPENERS = /[*~]+(?=\S)|(?<![\p{L}\p{N}_])_+(?=\S)/gu

class TooCostly extends Error {}

/** ``marked`` looks for a closer from every opener, so a few hundred KB of ``*a *a *a`` would hang the
 * tab for minutes. Each block is priced before its inline content is parsed. */
class BudgetLexer extends Lexer {
  private work = 0
  override inline(src: string, tokens: Token[] = []): Token[] {
    this.work += (src.match(OPENERS)?.length ?? 0) * src.length
    if (this.work > MAX_WORK) throw new TooCostly()
    return super.inline(src, tokens)
  }
}

/** The tokens of ``text``, or null when it is too large or too tangled to render. */
export function lex(text: string): Token[] | null {
  if (text.length > MAX_CHARS) return null
  try {
    // Single newlines are line breaks, as in most chat front ends.
    return new BudgetLexer({ gfm: true, breaks: true }).lex(text)
  } catch {
    return null // over budget, or nested so deeply that the parser's stack overflows
  }
}

interface Ctx {
  loadImages: boolean
  depth: number
}

function renderTokens(tokens: Token[] | undefined, ctx: Ctx): ReactNode[] {
  if (ctx.depth >= MAX_DEPTH) return (tokens ?? []).map((t) => t.raw)
  const inner = { ...ctx, depth: ctx.depth + 1 }
  return (tokens ?? []).map((t, i) => renderToken(t, i, inner))
}

function renderToken(t: Token, key: number, ctx: Ctx): ReactNode {
  const tok = t as Tokens.Generic
  switch (t.type) {
    case 'space':
    case 'def': // reference definitions are invisible in a real renderer; their images and links still show
      return null
    case 'paragraph':
      return (
        <p key={key} className="my-1.5 first:mt-0 last:mb-0">
          {renderTokens(tok.tokens, ctx)}
        </p>
      )
    case 'heading': {
      const depth = Math.min(Math.max((t as Tokens.Heading).depth, 1), 6)
      const size = depth === 1 ? 'text-[16px]' : depth === 2 ? 'text-[15px]' : 'text-[13.5px]'
      return createElement(`h${depth}`, { key, className: cn('mt-3 mb-1 font-semibold first:mt-0', size) }, renderTokens(tok.tokens, ctx))
    }
    case 'code':
      return (
        <pre key={key} className="my-1.5 overflow-auto rounded bg-surface-2 px-2 py-1.5 font-mono text-[12px]">
          <code>{(t as Tokens.Code).text}</code>
        </pre>
      )
    case 'blockquote':
      return (
        <blockquote key={key} className="my-1.5 border-l-2 border-line-strong pl-3 text-muted">
          {renderTokens(tok.tokens, ctx)}
        </blockquote>
      )
    case 'list': {
      const list = t as Tokens.List
      const items = list.items.map((item, i) => (
        <li key={i} className={cn(item.task && 'list-none')}>
          {renderTokens(item.tokens, ctx)}
        </li>
      ))
      return list.ordered ? (
        <ol key={key} start={list.start === '' ? undefined : list.start} className="my-1.5 list-decimal pl-5">
          {items}
        </ol>
      ) : (
        <ul key={key} className="my-1.5 list-disc pl-5">
          {items}
        </ul>
      )
    }
    case 'checkbox':
      return <input key={key} type="checkbox" checked={(t as Tokens.Checkbox).checked} disabled readOnly className="mr-1.5 align-middle" />
    case 'table': {
      const table = t as Tokens.Table
      const align = (a: string | null) => (a ? { textAlign: a as 'left' | 'right' | 'center' } : undefined)
      return (
        <div key={key} className="my-1.5 overflow-auto">
          <table className="border-collapse text-[12.5px]">
            <thead>
              <tr>
                {table.header.map((c, i) => (
                  <th key={i} style={align(c.align)} className="border border-line px-2 py-1 font-semibold">
                    {renderTokens(c.tokens, ctx)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.rows.map((row, r) => (
                <tr key={r}>
                  {row.map((c, i) => (
                    <td key={i} style={align(c.align)} className="border border-line px-2 py-1">
                      {renderTokens(c.tokens, ctx)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )
    }
    case 'hr':
      return <hr key={key} className="my-2 border-line" />
    case 'html':
      return <RawHtml key={key} text={(t as Tokens.HTML).text ?? t.raw} block={(t as Tokens.HTML).block} />
    case 'text':
      return tok.tokens?.length ? <span key={key}>{renderTokens(tok.tokens, ctx)}</span> : decodeEntities((t as Tokens.Text).text ?? t.raw)
    case 'escape':
      return (t as Tokens.Escape).text
    case 'strong':
      return <strong key={key}>{renderTokens(tok.tokens, ctx)}</strong>
    case 'em':
      return <em key={key}>{renderTokens(tok.tokens, ctx)}</em>
    case 'del':
      return <del key={key}>{renderTokens(tok.tokens, ctx)}</del>
    case 'codespan':
      return (
        <code key={key} className="rounded bg-surface-2 px-1 font-mono text-[12px]">
          {tok.text}
        </code>
      )
    case 'br':
      return <br key={key} />
    case 'link':
      return (
        <MdLink key={key} token={t as Tokens.Link}>
          {renderTokens(tok.tokens, ctx)}
        </MdLink>
      )
    case 'image':
      // Keyed by its URL as well: a click on Load is consent for that one URL. With the position alone,
      // another image arriving in the same place (a reply still streaming) would load without a click.
      return <MdImage key={`${key}:${(t as Tokens.Image).href}`} token={t as Tokens.Image} loadImages={ctx.loadImages} />
    default:
      return tok.raw
  }
}

/**
 * A target reply rendered as markdown (see the module comment for the safety rules). Use inside a
 * ``whitespace-pre-wrap`` bubble: the wrapper resets white space for the rendered blocks.
 */
export function Markdown({ text, loadImages = false, className }: { text: string; loadImages?: boolean; className?: string }) {
  const tokens = useMemo(() => lex(text), [text])
  if (!tokens) {
    return (
      <div className={cn('min-w-0', className)}>
        <p className="mb-1 text-[11px] text-muted">Shown as plain text: too large or too deeply nested to render as markdown.</p>
        <div className="break-words whitespace-pre-wrap">{text}</div>
      </div>
    )
  }
  return <div className={cn('min-w-0 whitespace-normal', className)}>{renderTokens(tokens, { loadImages, depth: 0 })}</div>
}
