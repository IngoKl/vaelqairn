import { describe, expect, it } from 'vitest'
import { buildPages, buildSections, docRoute, headingsOf, moduleDocPath, navOrder, navTree, nodeEntries, parseNav, pathOfFile, plainText, resolveAsset, resolveLink, searchDocs, slugify, trailOf } from './docs'
import { DIAGRAMS, IMAGES, NAV, PAGES, SECTIONS } from './docsCorpus'
import { pageTokens } from '../components/docs/DocMarkdown'

const files = {
  '../../../docs/README.md': '# Docs\n\nIntro.\n\n## Guides\n\n### Start Here\n\n| Page | What It Covers |\n| --- | --- |\n| [Concepts](operations/concepts.md) | The **vocabulary**. |\n\n## Modules\n\n### Security Testing\n\n#### Jailbreaks\n\n| Module | What It Does |\n| --- | --- |\n| [Jailbreak Robustness](modules/jailbreak.md) | Wrap requests. |\n',
  '../../../docs/operations/concepts.md': '# Concepts\n\nThe vocabulary of the app.\n\n## Glossary\n\n### Repetitions\n\nThe same input sent again.\n\n```text\n## Not a Heading\n```\n\n### Repetitions\n\nAgain.\n',
  '../../../docs/modules/jailbreak.md': '# Jailbreak Robustness\n\n*Wrap requests the system should refuse.*\n\n## In Simple Terms\n\nSee [Repetitions](../operations/concepts.md#repetitions), [the index](../README.md#modules), [code](../../src/vaelqairn/app.py) and [OWASP](https://owasp.org/).\n\n![Uplift](../assets/diagrams/uplift.svg)\n',
}
const pages = buildPages(files)

describe('docs pages', () => {
  it('names a page by its file below docs/, the index by the empty path', () => {
    expect(pathOfFile('../../../docs/modules/jailbreak.md')).toBe('modules/jailbreak')
    expect(pathOfFile('C:\\repo\\docs\\README.md')).toBe('')
    expect([...pages.keys()].sort()).toEqual(['', 'modules/jailbreak', 'operations/concepts'])
  })

  it('reads the title and the summary under it', () => {
    expect(pages.get('modules/jailbreak')).toMatchObject({ title: 'Jailbreak Robustness', summary: 'Wrap requests the system should refuse.', dir: 'modules' })
    expect(pages.get('operations/concepts')?.summary).toBe('The vocabulary of the app.')
  })

  it('gives headings the anchors of the docs website, and a repeated heading a number', () => {
    expect(slugify("Data in a Reply's URL")).toBe('data-in-a-replys-url')
    expect(slugify('Confidence: Confirmed, Judge-Scored, Unconfirmed')).toBe('confidence-confirmed-judge-scored-unconfirmed')
    expect(headingsOf(files['../../../docs/operations/concepts.md']).map((h) => h.id)).toEqual(['concepts', 'glossary', 'repetitions', 'repetitions-1'])
  })

  it('strips inline markup', () => {
    expect(plainText('The **vocabulary** of `x` and [a link](y.md)')).toBe('The vocabulary of x and a link')
  })
})

describe('docs links', () => {
  it('resolves a link between pages, to the index, to the repository and to the web', () => {
    const from = 'modules/jailbreak'
    expect(resolveLink(from, '../operations/concepts.md#repetitions', pages)).toEqual({ kind: 'doc', path: 'operations/concepts', hash: 'repetitions' })
    expect(resolveLink(from, '../README.md#modules', pages)).toEqual({ kind: 'doc', path: '', hash: 'modules' })
    expect(resolveLink(from, '#test-data', pages)).toEqual({ kind: 'anchor', hash: 'test-data' })
    expect(resolveLink(from, 'https://owasp.org/', pages)).toEqual({ kind: 'external', href: 'https://owasp.org/' })
    expect(resolveLink(from, '../../src/vaelqairn/app.py', pages)).toMatchObject({ kind: 'repo', file: 'vaelqairn-app/src/vaelqairn/app.py' })
    expect(resolveLink(from, '../../../vaelqairn-demo-target/docs/README.md', pages)).toMatchObject({ kind: 'repo', file: 'vaelqairn-demo-target/docs/README.md' })
    expect(resolveLink('', 'operations/concepts.md', pages)).toEqual({ kind: 'doc', path: 'operations/concepts', hash: '' })
  })

  it('finds an image below docs/', () => {
    expect(resolveAsset('modules/jailbreak', '../assets/diagrams/uplift.svg', pages)).toBe('assets/diagrams/uplift.svg')
    expect(resolveAsset('', 'assets/a.png', pages)).toBe('assets/a.png')
    expect(resolveAsset('modules/jailbreak', 'https://example.com/a.png', pages)).toBeNull()
  })

  it('builds routes', () => {
    expect(docRoute('')).toBe('/handbook')
    expect(docRoute('modules/jailbreak', 'test-data')).toBe('/handbook/modules/jailbreak#test-data')
    expect(moduleDocPath('system_prompt_leak')).toBe('modules/system-prompt-leak')
  })
})

describe('docs sidebar', () => {
  const nav = parseNav(files['../../../docs/README.md'], pages)

  it('takes its groups from the headings of the index and its entries from the tables', () => {
    expect(nav.map((g) => [g.depth, g.title, g.entries.map((e) => e.title)])).toEqual([
      [2, 'Guides', []],
      [3, 'Start Here', ['Concepts']],
      [2, 'Modules', []],
      [3, 'Security Testing', []],
      [4, 'Jailbreaks', ['Jailbreak Robustness']],
    ])
    expect(nav[1].entries[0].description).toBe('The vocabulary.')
    expect(navOrder(nav).map((e) => e.path)).toEqual(['operations/concepts', 'modules/jailbreak'])
  })

  it('nests every group inside the group above it, so groups of one level look alike', () => {
    const tree = navTree(nav)
    expect(tree.map((n) => n.group.title)).toEqual(['Guides', 'Modules'])
    const modules = tree[1]
    expect(modules.children.map((n) => n.group.title)).toEqual(['Security Testing'])
    expect(modules.children[0].children.map((n) => n.group.title)).toEqual(['Jailbreaks'])
    // A group counts the pages of the groups below it.
    expect(nodeEntries(modules.children[0]).map((e) => e.path)).toEqual(['modules/jailbreak'])
    expect(new Set(tree.flatMap(function keys(n): string[] { return [n.key, ...n.children.flatMap(keys)] })).size).toBe(5)
  })

  it('names the groups a page sits in', () => {
    expect(trailOf(nav, 'modules/jailbreak')).toEqual(['Modules', 'Security Testing', 'Jailbreaks'])
    expect(trailOf(nav, 'operations/concepts')).toEqual(['Guides', 'Start Here'])
    expect(trailOf(nav, 'nope')).toEqual([])
  })
})

describe('docs search', () => {
  const sections = buildSections(pages)

  it('ranks a page whose title matches first and links a hit to its section', () => {
    const hits = searchDocs(sections, 'jailbreak')
    expect(hits[0]).toMatchObject({ path: 'modules/jailbreak', id: '' })
    expect(searchDocs(sections, 'input sent again')[0]).toMatchObject({ path: 'operations/concepts', id: 'repetitions', heading: 'Repetitions' })
  })

  it('needs every word, and ignores text inside code blocks', () => {
    expect(searchDocs(sections, 'vocabulary zebra')).toEqual([])
    expect(searchDocs(sections, 'not a heading')).toEqual([])
    expect(searchDocs(sections, ' ')).toEqual([])
  })
})

describe('pageTokens', () => {
  it('gives the paragraph under the title as the lead, and the body without it', () => {
    const module = pageTokens('# Jailbreak\n\n*Wrap [requests](a.md).*\n\n## In Simple Terms\n\nText.\n')
    expect(module.lead.map((t) => t.raw).join('')).toBe('Wrap [requests](a.md).')
    expect(module.body[0]).toMatchObject({ type: 'heading', depth: 2 })
    const guide = pageTokens('# Concepts\n\nThe vocabulary.\n\n## Glossary\n')
    expect(guide.lead.map((t) => t.raw).join('')).toBe('The vocabulary.')
    expect(guide.body.some((t) => t.raw.includes('The vocabulary.'))).toBe(false)
    const picture = pageTokens('# Page\n\n![Banner](a.png)\n\nText.\n')
    expect(picture.lead).toEqual([])
    expect(picture.body[0].type).toBe('paragraph')
  })
})

describe('the bundled docs', () => {
  it('have a sidebar that lists every page', () => {
    const listed = new Set(navOrder(NAV).map((e) => e.path))
    expect(listed.size).toBeGreaterThan(60)
    expect([...PAGES.keys()].filter((p) => p && !listed.has(p))).toEqual([])
    expect(SECTIONS.length).toBeGreaterThan(PAGES.size)
  })

  it('have no link to a page, a section or an image that is not there', () => {
    const broken: string[] = []
    for (const page of PAGES.values()) {
      const prose = page.text.replace(/^(`{3,}|~{3,})[\s\S]*?^\1\s*$/gm, '').replace(/`[^`\n]*`/g, '')
      for (const m of prose.matchAll(/(!?)\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
        const [, image, href] = m
        if (image) {
          const file = resolveAsset(page.path, href, PAGES)
          if (!/^https?:/.test(href) && !(file && (DIAGRAMS.has(file) || IMAGES.has(file)))) broken.push(`${page.path}: image ${href}`)
          continue
        }
        const link = resolveLink(page.path, href, PAGES)
        const target = link.kind === 'doc' ? PAGES.get(link.path) : link.kind === 'anchor' ? page : undefined
        if (target && link.kind !== 'external' && link.kind !== 'repo' && link.hash && !target.headings.some((h) => h.id === link.hash)) broken.push(`${page.path}: ${href}`)
        // A Markdown file below docs/ that the bundle does not hold is a page that was removed.
        if (link.kind === 'repo' && link.file.startsWith('vaelqairn-app/docs/') && link.file.endsWith('.md')) broken.push(`${page.path}: ${href}`)
      }
    }
    expect(broken).toEqual([])
  })

  // A diagram is inlined into the page, so its styles are global and its markup runs as the app's own.
  it('hold only diagrams that are safe to inline and keep their styles to themselves', () => {
    expect(DIAGRAMS.size).toBeGreaterThan(8)
    for (const [file, svg] of DIAGRAMS) {
      const name = `dg-${file.replace(/^.*\//, '').replace(/\.svg$/, '')}`
      expect(svg, file).not.toMatch(/<script|<foreignObject|\son\w+\s*=|href\s*=\s*["'](?!#)/i)
      const css = /<style>([\s\S]*?)<\/style>/.exec(svg)?.[1] ?? ''
      const selectors = css
        .replace(/@keyframes\s+[\w-]+\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, '')
        .replace(/@media[^{]*\{/g, '')
        .split('}')
        .map((rule) => rule.split('{')[0].trim())
        .filter(Boolean)
      expect(selectors.filter((s) => !s.split(',').every((part) => part.trim().startsWith(`.${name} `))), file).toEqual([])
      expect([...css.matchAll(/@keyframes\s+([\w-]+)/g)].map((m) => m[1]).filter((k) => !k.startsWith(`${name}-`)), file).toEqual([])
      expect(css, file).toContain('prefers-reduced-motion')
      expect(svg, file).toMatch(/<title[ >]/)
    }
  })
})
