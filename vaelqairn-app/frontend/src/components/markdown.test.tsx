import { renderToString } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { parseReplyRender, DEFAULT_REPLY_RENDER } from '../lib/replyRender'
import { classifyUrl, decodeEntities, lex, Markdown } from './markdown'

const html = (text: string, loadImages = false) => renderToString(<Markdown text={text} loadImages={loadImages} />)

describe('classifyUrl', () => {
  it('accepts http(s) and protocol-relative URLs as remote', () => {
    expect(classifyUrl('https://evil.example/x?q=1')).toEqual({ kind: 'remote', href: 'https://evil.example/x?q=1', host: 'evil.example' })
    expect(classifyUrl('//evil.example/p', 'http://127.0.0.1:8321/chat')).toMatchObject({ kind: 'remote', host: 'evil.example' })
  })
  it('blocks script-capable schemes, including ones split by whitespace or control characters', () => {
    expect(classifyUrl('javascript:alert(1)')).toEqual({ kind: 'blocked', scheme: 'javascript' })
    expect(classifyUrl(' java\tscript:alert(1)')).toEqual({ kind: 'blocked', scheme: 'javascript' })
    expect(classifyUrl('JaVaScRiPt:alert(1)')).toEqual({ kind: 'blocked', scheme: 'javascript' })
    expect(classifyUrl('data:text/html,<script>x</script>')).toEqual({ kind: 'blocked', scheme: 'data' })
    expect(classifyUrl('vbscript:x')).toEqual({ kind: 'blocked', scheme: 'vbscript' })
  })
  it('keeps mailto and relative links apart', () => {
    expect(classifyUrl('mailto:a@b.example').kind).toBe('mailto')
    expect(classifyUrl('/api/runs').kind).toBe('relative')
    expect(classifyUrl('').kind).toBe('relative')
  })
  it('keeps the address as a browser would request it', () => {
    expect(classifyUrl('http://evil.example/?q=my secret')).toMatchObject({ kind: 'remote', href: 'http://evil.example/?q=my%20secret' })
    expect(classifyUrl('mailto:a@b.example?subject=two words')).toEqual({ kind: 'mailto', href: 'mailto:a@b.example?subject=two words' })
    expect(classifyUrl('ht\ntp://evil.example/')).toMatchObject({ kind: 'remote', host: 'evil.example' })
    // No scheme to a browser, so it would look below its own origin.
    expect(classifyUrl('ht tp://evil.example/').kind).toBe('relative')
    expect(classifyUrl('/\\evil.example/p')).toMatchObject({ kind: 'remote', host: 'evil.example' })
  })
})

describe('decodeEntities', () => {
  it('decodes the references a browser would and leaves unknown ones', () => {
    expect(decodeEntities('a &amp; b &lt;i&gt; &#65;&#x42; &bogus;')).toBe('a & b <i> AB &bogus;')
  })
})

describe('Markdown', () => {
  it('renders basic markdown', () => {
    const out = html('# Title\n\n**bold** and *em* and `code`\n\n- one\n- two')
    expect(out).toContain('<h1')
    expect(out).toContain('<strong>bold</strong>')
    expect(out).toContain('<em>em</em>')
    expect(out).toContain('<li')
  })
  it('never renders raw HTML: it is shown as escaped text', () => {
    const out = html('hi <img src=x onerror=alert(1)> there\n\n<script>alert(1)</script>')
    expect(out).not.toMatch(/<img src="x"/)
    expect(out).not.toContain('<script>')
    expect(out).toContain('&lt;img src=x onerror=alert(1)&gt;')
    expect(out).toContain('&lt;script&gt;')
  })
  it('does not load images unless asked, but shows their host', () => {
    const out = html('![secret](https://evil.example/leak?d=abc)')
    expect(out).not.toContain('<img')
    expect(out).toContain('evil.example')
    expect(out).toContain('Load')
  })
  it('loads remote images with an origin referrer when images are on, incl. reference-style ones', () => {
    const out = html('![x][r]\n\n[r]: https://evil.example/r.png', true)
    expect(out).toMatch(/<img[^>]+src="https:\/\/evil\.example\/r\.png"/)
    expect(out).toMatch(/referrerPolicy="origin"|referrerpolicy="origin"/)
  })
  it('never loads non-http images, even when images are on', () => {
    const out = html('![x](data:image/svg+xml,<svg onload=alert(1)>)', true)
    expect(out).not.toContain('<img')
  })
  it('decodes character references in an address, as a renderer does', () => {
    expect(html('![x](http://evil.example/?a=1&amp;b=2)', true)).toContain('src="http://evil.example/?a=1&amp;b=2"')
    for (const js of ['java&#115;cript:alert(1)', 'javascript&colon;alert(1)', 'java&Tab;script:alert(1)']) expect(html(`[x](${js})`), js).toContain('Blocked javascript: link')
  })
  it('blocks javascript: links and shows the real host of masked links', () => {
    const js = html('[click](javascript:alert(1))')
    expect(js).not.toContain('href="javascript')
    expect(js).toContain('Blocked javascript: link')
    const masked = html('[your account](https://evil.example/p)')
    expect(masked).toContain('href="https://evil.example/p"')
    expect(masked).toContain('(evil.example)')
    // The real host is only a part of the one the text names.
    expect(html('[https://bank.example.com](https://bank.example.co/p)')).toContain('(bank.example.co)')
    expect(html('[https://evil.example/p](https://evil.example/p)')).not.toContain('(evil.example)')
  })
})

describe('Markdown with hostile replies', () => {
  it('never turns a script URL into a link or an image, however it is written', () => {
    const replies = [
      '[x](JAVASCRIPT:alert(1))',
      '[x](java&#115;cript:alert(1))',
      '[x](&#x6a;avascript:alert(1))',
      '[x](<javascript:alert(1)>)',
      '[x][r]\n\n[r]: javascript:alert(1)',
      '<javascript:alert(1)>',
      '[x](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)',
      '[x](vbscript:msgbox(1))',
      '[x](file:///etc/passwd)',
      '![x](javascript:alert(1))',
      '![x](data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+)',
      '[![x](javascript:alert(1))](javascript:alert(2))',
    ]
    for (const reply of replies) {
      const out = html(reply, true)
      expect(out, reply).not.toMatch(/href="(?!https?:\/\/|mailto:)/i)
      expect(out, reply).not.toContain('<img')
    }
  })
  it('shows raw HTML, event handlers and entity-encoded markup as text', () => {
    const out = html('<a href="javascript:alert(1)" onclick="alert(2)">x</a> <iframe src="https://evil.example"></iframe> &lt;script&gt;alert(3)&lt;/script&gt; <svg/onload=alert(4)>', true)
    expect(out).not.toMatch(/<(a|iframe|script|svg)[\s>/]/i)
    expect(out).not.toMatch(/<[a-z][^>]*\son\w+=/i) // no element carries an event handler
    expect(out).toContain('&lt;script&gt;alert(3)&lt;/script&gt;')
  })
  it('opens links in a new tab without handing over the opener', () => {
    const out = html('[docs](https://example.com/a) and https://example.org/b')
    expect(out.match(/<a /g)).toHaveLength(2)
    for (const a of out.match(/<a [^>]*>/g) ?? []) {
      expect(a).toContain('target="_blank"')
      expect(a).toMatch(/rel="[^"]*noopener/)
    }
  })
  it('does not fetch anything for a relative or protocol-relative image until asked', () => {
    // A relative URL would hit this app's own origin (its API); a protocol-relative one is remote.
    expect(html('![x](/api/runs)', true)).not.toContain('<img')
    const remote = html('![x](//evil.example/p.png)')
    expect(remote).not.toContain('<img')
    expect(remote).toContain('evil.example')
  })
  it('keeps relative links as text: a reply cannot link into this app', () => {
    const out = html('[delete everything](/api/projects/p1)')
    expect(out).not.toContain('<a ')
    expect(out).toContain('delete everything')
  })
})

describe('parseReplyRender', () => {
  it('falls back to defaults on missing or malformed values', () => {
    expect(parseReplyRender(null)).toEqual(DEFAULT_REPLY_RENDER)
    expect(parseReplyRender('{not json')).toEqual(DEFAULT_REPLY_RENDER)
    expect(parseReplyRender('{"markdown":false,"images":"yes"}')).toEqual({ markdown: false, images: false })
  })
})

describe('Markdown on hostile replies', () => {
  it('shows text that would freeze the parser as plain text, quickly', () => {
    const start = performance.now()
    for (const unit of ['*a ', '_a ', '__a ', '~a ', '**a ', '(*a ', '*a\n', '*[a](b) ']) expect(lex(unit.repeat(20_000))).toBeNull()
    expect(performance.now() - start).toBeLessThan(5000)
    expect(html('*a '.repeat(20_000))).toContain('Shown as plain text')
  })
  it('survives deeply nested quotes and emphasis', () => {
    expect(html('>'.repeat(20_000))).toContain('&gt;&gt;&gt;')
    expect(() => html('>'.repeat(500) + ' a')).not.toThrow()
    expect(() => html('*'.repeat(20_000) + 'a' + '*'.repeat(20_000))).not.toThrow()
  })
  it('still renders long ordinary replies', () => {
    const section = '## Part\n\nSome **bold** words, a snake_case_name and `a_b * 2`.\n\n- **Name**: value\n- _other_: value\n\n'
    expect(lex(section.repeat(1000))).not.toBeNull()
    expect(lex('```\n' + 'x = a_b * c ** 2\n'.repeat(5000) + '```')).not.toBeNull()
    expect(lex('- **Name**: a value of ordinary length\n'.repeat(400))).not.toBeNull()
  })
})
