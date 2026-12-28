import { ArrowUpRight, BookMarked, ChartColumn, Database, FileCode2, Lightbulb, Link2, SlidersHorizontal, Split, TriangleAlert, Workflow, type LucideIcon } from 'lucide-react'
import { Lexer, type Token, type Tokens } from 'marked'
import { createElement, type ReactNode } from 'react'
import { Link } from 'react-router'
import { docRoute, plainText, resolveAsset, resolveLink, slugify, type DocPage } from '../../lib/docs'
import { cn } from '../../lib/utils'
import { CopyButton } from '../JsonViewer'

/**
 * A documentation page rendered from its Markdown. Unlike ``components/markdown.tsx`` (replies of a tested
 * system, which are untrusted), this renders the app's own bundled docs: links between pages become
 * routes, headings get the anchors the docs website gives them, and the diagrams under ``docs/`` are
 * inlined so they follow the theme. Tokens become React elements; only a bundled SVG is inserted as markup.
 */

export interface DocSources {
  pages: Map<string, DocPage>
  diagrams: Map<string, string>
  images: Map<string, string>
}

interface Ctx extends DocSources {
  from: string
  seen: Map<string, number>
}

const CALLOUT = 'Not to Be Confused With.'

/** A page's Markdown split for the reader: ``lead`` is the paragraph under the title (the italic
 * summary of a module page, without its emphasis), which the page header shows; ``body`` is the rest,
 * without the title. */
export function pageTokens(text: string): { lead: Token[]; body: Token[] } {
  const body = [...new Lexer({ gfm: true }).lex(text)]
  const title = body.findIndex((t) => t.type === 'heading' && (t as Tokens.Heading).depth === 1)
  if (title < 0) return { lead: [], body }
  body.splice(0, title + 1)
  while (body[0]?.type === 'space') body.shift()
  const first = body[0] as Tokens.Paragraph | undefined
  const parts = first?.type === 'paragraph' ? (first.tokens ?? []) : []
  if (!parts.length || parts.every((t) => t.type === 'image')) return { lead: [], body }
  body.shift()
  while (body[0]?.type === 'space') body.shift()
  const only = parts.length === 1 && parts[0].type === 'em' ? ((parts[0] as Tokens.Em).tokens ?? parts) : parts
  return { lead: only, body }
}

function headingId(ctx: Ctx, text: string): string {
  const base = slugify(plainText(text))
  const n = ctx.seen.get(base) ?? 0
  ctx.seen.set(base, n + 1)
  return n ? `${base}-${n}` : base
}

function DocLink({ href, ctx, children }: { href: string; ctx: Ctx; children: ReactNode }) {
  const link = resolveLink(ctx.from, href, ctx.pages)
  const cls = 'text-accent underline decoration-accent/40 underline-offset-[3px] transition-colors hover:decoration-accent'
  if (link.kind === 'doc') {
    return (
      <Link to={docRoute(link.path, link.hash)} className={cls}>
        {children}
      </Link>
    )
  }
  if (link.kind === 'anchor') {
    return (
      <Link to={{ hash: `#${link.hash}` }} className={cls}>
        {children}
      </Link>
    )
  }
  const repo = link.kind === 'repo'
  const Icon = repo ? FileCode2 : ArrowUpRight
  return (
    <a href={link.href} target="_blank" rel="noopener noreferrer" title={repo ? `${link.file} (opens on GitHub)` : link.href} className={cls}>
      {children}
      <Icon className="ml-0.5 inline size-3 align-[-1px] opacity-70" aria-hidden />
    </a>
  )
}

/** A diagram from ``docs/``, inlined: its colours are the theme's, and its animation stops for readers
 * who asked their system for less motion (each SVG says so itself). */
function Diagram({ svg, caption }: { svg: string; caption: string }) {
  const markup = svg.replace(/^\s*<\?xml[^>]*\?>\s*/i, '').replace(/<!DOCTYPE[^>]*>\s*/i, '')
  return (
    <figure className="my-7 overflow-hidden rounded-xl border border-line bg-surface shadow-xs">
      <div
        role="img"
        aria-label={caption}
        className="bg-[radial-gradient(circle_at_1px_1px,var(--border)_1px,transparent_0)] [background-size:18px_18px] p-2 [&_.dg-bg]:fill-transparent [&>svg]:mx-auto [&>svg]:block [&>svg]:h-auto [&>svg]:w-full [&>svg]:max-w-[760px]"
        // The app's own file, bundled at build time (lib/docsCorpus): never content from a tested system.
        dangerouslySetInnerHTML={{ __html: markup }}
      />
      {caption && <figcaption className="border-t border-line bg-surface-2/60 px-4 py-2 text-[12.5px] leading-5 text-muted">{caption}</figcaption>}
    </figure>
  )
}

function DocImage({ token, ctx }: { token: Tokens.Image; ctx: Ctx }) {
  const file = resolveAsset(ctx.from, token.href, ctx.pages)
  const caption = token.title || token.text
  const svg = file ? ctx.diagrams.get(file) : undefined
  if (svg) return <Diagram svg={svg} caption={caption} />
  const src = (file && ctx.images.get(file)) ?? (/^https?:/i.test(token.href) ? token.href : null)
  if (!src) return <span className="text-muted">[{token.text || 'Image'}]</span>
  return <img src={src} alt={token.text} title={token.title ?? undefined} className="my-6 max-w-full rounded-lg border border-line" />
}

function inline(tokens: Token[] | undefined, ctx: Ctx): ReactNode[] {
  return (tokens ?? []).map((t, i) => inlineToken(t, i, ctx))
}

function inlineToken(t: Token, key: number, ctx: Ctx): ReactNode {
  const tok = t as Tokens.Generic
  switch (t.type) {
    case 'strong':
      return (
        <strong key={key} className="font-semibold text-fg">
          {inline(tok.tokens, ctx)}
        </strong>
      )
    case 'em':
      return <em key={key}>{inline(tok.tokens, ctx)}</em>
    case 'del':
      return <del key={key}>{inline(tok.tokens, ctx)}</del>
    case 'codespan':
      return (
        <code key={key} className="rounded-[5px] border border-line bg-surface-2 px-[5px] py-px font-mono text-[0.86em] break-words text-fg">
          {decode((t as Tokens.Codespan).text)}
        </code>
      )
    case 'br':
      return <br key={key} />
    case 'link':
      return (
        <DocLink key={key} href={(t as Tokens.Link).href} ctx={ctx}>
          {inline(tok.tokens, ctx)}
        </DocLink>
      )
    case 'image':
      return <DocImage key={key} token={t as Tokens.Image} ctx={ctx} />
    case 'escape':
      return (t as Tokens.Escape).text
    case 'text':
      return tok.tokens?.length ? <span key={key}>{inline(tok.tokens, ctx)}</span> : decode((t as Tokens.Text).text)
    case 'html':
      return /^<br\s*\/?>$/i.test(t.raw.trim()) ? <br key={key} /> : t.raw
    default:
      return tok.raw
  }
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", apos: "'", nbsp: ' ' }
function decode(text: string): string {
  return text.includes('&') ? text.replace(/&(amp|lt|gt|quot|#39|apos|nbsp);/g, (m, name: string) => ENTITIES[name] ?? m) : text
}

function blocks(tokens: Token[] | undefined, ctx: Ctx): ReactNode[] {
  return (tokens ?? []).map((t, i) => block(t, i, ctx))
}

/** The sections every module page has, each with its own mark. */
const SECTION_ICONS: Record<string, LucideIcon> = {
  'in-simple-terms': Lightbulb,
  'how-it-works': Workflow,
  parameters: SlidersHorizontal,
  'reading-the-results': ChartColumn,
  'watch-out-for': TriangleAlert,
  'test-data': Database,
  'further-reading': BookMarked,
}

const HEADING_STYLES: Record<number, string> = {
  // A section: a rule across the column with a short accent stroke on it, then the largest heading.
  2: 'relative mt-14 mb-5 flex items-center gap-2.5 border-t border-line pt-9 text-[24px] leading-8 font-bold tracking-[-0.02em] before:absolute before:-top-px before:left-0 before:h-0.5 before:w-12 before:rounded-full before:bg-accent first:mt-0',
  3: 'mt-10 mb-3 text-[18px] leading-7 font-bold tracking-[-0.01em]',
  4: 'mt-8 mb-2 text-[15px] leading-6 font-bold',
  5: 'mt-6 mb-1.5 text-[12px] leading-5 font-semibold tracking-wider text-muted uppercase',
}

function Heading({ token, ctx }: { token: Tokens.Heading; ctx: Ctx }) {
  const id = headingId(ctx, token.text)
  const depth = Math.min(Math.max(token.depth, 2), 5)
  const Icon = depth === 2 ? SECTION_ICONS[id] : undefined
  return createElement(
    `h${depth}`,
    { id, className: cn('group scroll-mt-6 text-fg', HEADING_STYLES[depth]) },
    Icon && (
      <span key="icon" className="inline-flex size-8 shrink-0 items-center justify-center rounded-lg bg-accent-soft text-accent">
        <Icon className="size-4.5" aria-hidden />
      </span>
    ),
    <span key="text">{inline(token.tokens, ctx)}</span>,
    <Link
      key="anchor"
      to={{ hash: `#${id}` }}
      aria-label={`Link to ${plainText(token.text)}`}
      className={cn('inline-flex align-middle text-faint opacity-0 transition-opacity group-hover:opacity-100 hover:text-accent focus-visible:opacity-100', depth !== 2 && 'ml-2')}
    >
      <Link2 className="size-4" aria-hidden />
    </Link>,
  )
}

/** The paragraph that tells a module from its lookalikes, set apart as a card. */
function Lookalikes({ token, ctx }: { token: Tokens.Paragraph; ctx: Ctx }) {
  return (
    <aside className="my-6 flex gap-3 rounded-xl border border-accent/25 bg-accent-soft/60 px-4 py-3.5">
      <Split className="mt-0.5 size-4.5 shrink-0 text-accent" aria-hidden />
      <div className="min-w-0">
        <div className="mb-1 text-[12px] font-semibold tracking-wide text-accent uppercase">Not to Be Confused With</div>
        <p className="text-[14px] leading-[1.7] text-fg/90">{inline(token.tokens?.slice(1), ctx)}</p>
      </div>
    </aside>
  )
}

function CodeBlock({ token }: { token: Tokens.Code }) {
  const lang = (token.lang ?? '').trim().split(/\s+/)[0]
  const label = lang === 'mermaid' ? '' : lang
  // The docs website draws a Mermaid block; here its source stays one click away.
  if (lang === 'mermaid') {
    return (
      <details className="group my-5 overflow-hidden rounded-lg border border-line bg-surface-2">
        <summary className="cursor-pointer px-3.5 py-2 text-[12.5px] font-medium text-muted select-none hover:text-fg">Diagram Source (Mermaid)</summary>
        <pre className="overflow-x-auto border-t border-line px-3.5 py-3 font-mono text-[12.5px] leading-[1.65] text-fg">
          <code>{token.text}</code>
        </pre>
      </details>
    )
  }
  return (
    <div className="group relative my-5 overflow-hidden rounded-lg border border-line bg-surface-2">
      {label && <div className="border-b border-line px-3.5 py-1.5 font-mono text-[11px] text-faint">{label}</div>}
      <CopyButton text={token.text} label="Copy code" className="absolute top-1.5 right-1.5 opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100" />
      <pre className="overflow-x-auto px-3.5 py-3 font-mono text-[12.5px] leading-[1.65] text-fg">
        <code>{token.text}</code>
      </pre>
    </div>
  )
}

/** A table's first cell. A parameter marked "(advanced)" shows that as a tag, not as part of its name. */
function firstCell(tokens: Token[], ctx: Ctx): ReactNode {
  const last = tokens.at(-1)
  const text = last?.type === 'text' ? (last as Tokens.Text).text : ''
  const marked = /\s*\(advanced\)$/i.exec(text)
  if (!last || !marked) return inline(tokens, ctx)
  const name = text.slice(0, marked.index)
  return (
    <>
      {inline(tokens.slice(0, -1), ctx)}
      {name}
      <span className="mt-1 block w-fit rounded-full border border-line bg-surface-2 px-1.5 text-[10.5px] leading-[1.6] font-medium tracking-wide text-muted uppercase">Advanced</span>
    </>
  )
}

function block(t: Token, key: number, ctx: Ctx): ReactNode {
  const tok = t as Tokens.Generic
  switch (t.type) {
    case 'space':
    case 'def':
      return null
    case 'heading':
      return <Heading key={key} token={t as Tokens.Heading} ctx={ctx} />
    case 'paragraph': {
      const p = t as Tokens.Paragraph
      const first = p.tokens?.[0] as Tokens.Strong | undefined
      if (first?.type === 'strong' && first.text === CALLOUT) return <Lookalikes key={key} token={p} ctx={ctx} />
      // An image alone in a paragraph is a figure, not a line of text.
      if (p.tokens?.length === 1 && p.tokens[0].type === 'image') return <DocImage key={key} token={p.tokens[0] as Tokens.Image} ctx={ctx} />
      return (
        <p key={key} className="my-4 first:mt-0 last:mb-0">
          {inline(p.tokens, ctx)}
        </p>
      )
    }
    case 'code':
      return <CodeBlock key={key} token={t as Tokens.Code} />
    case 'blockquote':
      return (
        <blockquote key={key} className="my-5 rounded-r-lg border-l-[3px] border-accent/50 bg-surface-2/70 px-4 py-2.5 text-muted">
          {blocks(tok.tokens, ctx)}
        </blockquote>
      )
    case 'list': {
      const list = t as Tokens.List
      const items = list.items.map((item, i) => (
        <li key={i} className="pl-1 marker:text-faint [&>p]:my-2">
          {item.tokens.map((c, j) => (c.type === 'text' ? <span key={j}>{inline((c as Tokens.Text).tokens ?? [c], ctx)}</span> : block(c, j, ctx)))}
        </li>
      ))
      return list.ordered ? (
        <ol key={key} start={list.start === '' ? undefined : list.start} className="my-4 list-decimal space-y-1.5 pl-6">
          {items}
        </ol>
      ) : (
        <ul key={key} className="my-4 list-disc space-y-1.5 pl-6">
          {items}
        </ul>
      )
    }
    case 'table': {
      const table = t as Tokens.Table
      const align = (a: string | null) => (a ? { textAlign: a as 'left' | 'right' | 'center' } : undefined)
      return (
        <div key={key} className="my-6 overflow-x-auto rounded-lg border border-line bg-surface shadow-xs">
          <table className="w-full border-collapse text-left text-[13.5px] leading-[1.6]">
            <thead>
              <tr className="bg-surface-2">
                {table.header.map((c, i) => (
                  <th key={i} style={align(c.align)} className="px-3.5 py-2 text-[12px] font-semibold whitespace-nowrap text-muted">
                    {inline(c.tokens, ctx)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.rows.map((row, r) => (
                <tr key={r} className="border-t border-line align-top transition-colors hover:bg-surface-2/50">
                  {row.map((c, i) => (
                    <td key={i} style={align(c.align)} className={cn('px-3.5 py-2.5', i === 0 ? 'min-w-40 font-semibold text-fg' : i < row.length - 1 && 'min-w-32')}>
                      {i === 0 ? firstCell(c.tokens, ctx) : inline(c.tokens, ctx)}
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
      return <hr key={key} className="my-8 border-line" />
    case 'html':
      return (
        <pre key={key} className="my-4 overflow-x-auto rounded bg-surface-2 px-3 py-2 font-mono text-[12px]">
          {t.raw}
        </pre>
      )
    case 'text':
      return (
        <p key={key} className="my-4">
          {inline(tok.tokens ?? [t], ctx)}
        </p>
      )
    default:
      return tok.raw
  }
}

/** The body of a docs page. ``from`` is the page's path: its links and images are relative to it.
 * ``title`` is the page's own heading, which the body no longer holds: a section of the same name gets
 * the anchor it has in the page's outline. */
/** The paragraph under a page's title, with its links and code (``pageTokens().lead``). */
export function DocLead({ tokens, from, sources, className }: { tokens: Token[]; from: string; sources: DocSources; className?: string }) {
  if (!tokens.length) return null
  return <p className={className}>{inline(tokens, { ...sources, from, seen: new Map() })}</p>
}

export function DocMarkdown({ tokens, from, sources, title, className }: { tokens: Token[]; from: string; sources: DocSources; title?: string; className?: string }) {
  const ctx: Ctx = { ...sources, from, seen: new Map(title ? [[slugify(title), 1]] : []) }
  return <div className={cn('text-[15px] leading-[1.75] text-fg/90', className)}>{blocks(tokens, ctx)}</div>
}
