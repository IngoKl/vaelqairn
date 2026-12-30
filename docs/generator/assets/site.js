// Vaelqairn Docs: theme, navigation drawer, contents highlighting, copy buttons, search and diagrams.
(() => {
  const doc = document.documentElement
  const body = document.body
  const root = body.dataset.root || ''

  // --- Theme -----------------------------------------------------------------------------------------
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)')
  const isDark = () => (doc.dataset.theme ? doc.dataset.theme === 'dark' : prefersDark.matches)
  document.querySelector('.theme')?.addEventListener('click', () => {
    const next = isDark() ? 'light' : 'dark'
    doc.dataset.theme = next
    try {
      localStorage.setItem('docs-theme', next)
    } catch {
      /* private mode: the choice lasts for this page only */
    }
    window.dispatchEvent(new Event('docs-theme'))
  })
  // Following the system setting (no choice saved): redraw what depends on it when it changes.
  prefersDark.addEventListener?.('change', () => {
    if (!doc.dataset.theme) window.dispatchEvent(new Event('docs-theme'))
  })

  // --- Navigation drawer (small screens) ---------------------------------------------------------------
  const menu = document.querySelector('.menu')
  const scrim = document.querySelector('.scrim')
  const setNav = (open) => {
    body.classList.toggle('nav-open', open)
    menu?.setAttribute('aria-expanded', String(open))
    if (scrim) scrim.hidden = !open
  }
  menu?.addEventListener('click', () => setNav(!body.classList.contains('nav-open')))
  scrim?.addEventListener('click', () => setNav(false))
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && body.classList.contains('nav-open')) {
      setNav(false)
      menu?.focus()
    }
  })
  // A link to a section of the current page doesn't reload it: close the drawer so the section shows.
  document.querySelector('.sidebar')?.addEventListener('click', (ev) => {
    if (ev.target.closest('a')) setNav(false)
  })

  // Keep the current page visible in a long sidebar.
  const sidebar = document.querySelector('.sidebar')
  const active = sidebar?.querySelector('a.active')
  if (sidebar && active) {
    const top = active.getBoundingClientRect().top - sidebar.getBoundingClientRect().top
    if (top > sidebar.clientHeight * 0.7) sidebar.scrollTop = top - sidebar.clientHeight / 3
  }

  // --- "On This Page" highlighting ---------------------------------------------------------------------
  const tocLinks = [...document.querySelectorAll('.toc a')]
  if (tocLinks.length) {
    const targets = tocLinks
      .map((a) => [a, document.getElementById(decodeURIComponent(a.hash.slice(1)))])
      .filter(([, h]) => h)
    let ticking = false
    const update = () => {
      ticking = false
      const offset = parseFloat(getComputedStyle(doc).scrollPaddingTop) || 80
      let current = targets[0]
      for (const t of targets) if (t[1].getBoundingClientRect().top - offset <= 4) current = t
      if (window.innerHeight + window.scrollY >= document.body.scrollHeight - 2) current = targets[targets.length - 1]
      tocLinks.forEach((a) => a.classList.toggle('active', a === current[0]))
    }
    window.addEventListener('scroll', () => {
      if (!ticking) requestAnimationFrame(update)
      ticking = true
    }, { passive: true })
    update()
  }

  // A table wider than the column scrolls sideways: let the keyboard reach it.
  document.querySelectorAll('.table-wrap').forEach((t) => {
    if (t.scrollWidth > t.clientWidth) t.tabIndex = 0
  })

  // --- Copy buttons ------------------------------------------------------------------------------------
  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      const area = Object.assign(document.createElement('textarea'), { value: text })
      area.style.position = 'fixed'
      area.style.opacity = '0'
      document.body.append(area)
      area.select()
      const ok = document.execCommand('copy')
      area.remove()
      return ok
    }
  }
  document.querySelectorAll('.code .copy').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ok = await copyText(btn.closest('.code').querySelector('pre').innerText.replace(/\n$/, ''))
      btn.textContent = ok ? 'Copied' : 'Copy failed'
      btn.classList.toggle('done', ok)
      setTimeout(() => {
        btn.textContent = 'Copy'
        btn.classList.remove('done')
      }, 1600)
    })
  })

  // --- Search ------------------------------------------------------------------------------------------
  const input = document.getElementById('search')
  const box = document.getElementById('search-results')
  let entries = null
  let selected = -1
  const load = () =>
    (entries ??= (window.DOCS_SEARCH || []).map((e) => ({
      ...e,
      tl: e.t.toLowerCase(),
      hl: (e.h || '').toLowerCase(),
      xl: e.x.toLowerCase(),
    })))
  const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const mark = (text, terms) => {
    if (!terms.length) return escapeHtml(text)
    const re = new RegExp(`(${terms.map(escapeRe).join('|')})`, 'gi')
    return text.split(re).map((part, i) => (i % 2 ? `<mark>${escapeHtml(part)}</mark>` : escapeHtml(part))).join('')
  }
  // A term matches the start of a word ("test" finds "testing"); one or two letters only a whole word,
  // so that "CI" doesn't find "decisions".
  const wordRe = (t) => new RegExp(`(?<![\\p{L}\\p{N}])${escapeRe(t)}${t.length < 3 ? '(?![\\p{L}\\p{N}])' : ''}`, 'u')
  const snippet = (e, terms) => {
    const at = Math.min(...terms.map((t) => e.xl.search(wordRe(t))).filter((i) => i >= 0), Infinity)
    if (at === Infinity) return e.x.slice(0, 150) + (e.x.length > 150 ? '…' : '')
    const start = Math.max(0, at - 60)
    return (start ? '…' : '') + e.x.slice(start, start + 170) + (start + 170 < e.x.length ? '…' : '')
  }
  // Words of a typed question that would rule out, or rank, pages for the wrong reason.
  const STOP = new Set('a an and are can do does for how i in is it my of on or should the to what when which why with'.split(' '))
  const search = (q) => {
    const words = q.toLowerCase().split(/\s+/).map((t) => t.replace(/^[?!,"(]+|[?!,.")]+$/g, ''))
    const kept = words.filter((t) => (t.length > 1 && !STOP.has(t)) || /\d/.test(t))
    const terms = kept.length ? kept : words.filter((t) => t.length > 1)
    if (!terms.length) return { terms, hits: [] }
    const phrase = q.trim().toLowerCase()
    const res = terms.map(wordRe)
    const hits = []
    for (const e of load()) {
      let score = 0
      let found = 0
      for (const re of res) {
        const inT = re.test(e.tl)
        const inH = re.test(e.hl)
        if (!inT && !inH && !re.test(e.xl)) continue
        found++
        score += inT ? (inH ? 13 : 10) : inH ? 7 : 1
      }
      if (!found) continue
      if (terms.length > 1 && (e.hl.includes(phrase) || e.tl.includes(phrase))) score += 12
      else if (terms.length > 1 && e.xl.includes(phrase)) score += 4
      if (!e.h) score += 2 // the page itself before its sections
      // Developer pages repeat the users' words in code and contracts: rank the guides first.
      if (e.u.includes('/developer/')) score *= 0.7
      hits.push({ e, score, found })
    }
    // Sections with every term; when there is none, those with the most.
    const most = Math.max(0, ...hits.map((h) => h.found))
    hits.splice(0, hits.length, ...hits.filter((h) => h.found === most && most * 2 >= terms.length))
    hits.sort((a, b) => b.score - a.score)
    return { terms, hits: hits.slice(0, 14) }
  }
  const results = () => [...box.querySelectorAll('.result')]
  const select = (i) => {
    const list = results()
    if (!list.length) return
    selected = (i + list.length) % list.length
    list.forEach((el, k) => el.setAttribute('aria-selected', String(k === selected)))
    // Focus stays in the input: this is how a screen reader learns which result is selected.
    input.setAttribute('aria-activedescendant', list[selected].id)
    list[selected].scrollIntoView({ block: 'nearest' })
  }
  const open = (show) => {
    box.hidden = !show
    input.setAttribute('aria-expanded', String(show))
    if (!show) input.removeAttribute('aria-activedescendant')
  }
  const render = () => {
    const q = input.value.trim()
    if (!q || !window.DOCS_SEARCH) return open(false)
    const { terms, hits } = search(q)
    selected = -1
    input.removeAttribute('aria-activedescendant')
    box.innerHTML = hits.length
      ? hits
          .map(
            ({ e }, i) =>
              `<a class="result" role="option" id="search-result-${i}" href="${root}${e.u}">` +
              `<div class="r-path">${escapeHtml(e.p)}${e.h ? ' › ' + escapeHtml(e.t) : ''}</div>` +
              `<div class="r-title">${mark(e.h || e.t, terms)}</div>` +
              `<div class="r-snippet">${mark(snippet(e, terms), terms)}</div></a>`,
          )
          .join('')
      : `<div class="r-empty">No results for “${escapeHtml(q)}”.</div>`
    open(true)
    if (hits.length) select(0)
  }
  // The index is most of a page's weight, so it is fetched when the reader first turns to the search.
  // A script tag, not fetch(): the site also works when opened from disk.
  const fetchIndex = () => {
    if (window.DOCS_SEARCH || document.getElementById('search-index')) return
    const script = Object.assign(document.createElement('script'), { id: 'search-index', src: `${root}assets/search-index.js` })
    script.onload = () => {
      entries = null
      if (document.activeElement === input) render()
    }
    script.onerror = () => script.remove()
    document.head.append(script)
  }
  if (input && box) {
    input.addEventListener('input', render)
    input.addEventListener('focus', () => {
      fetchIndex()
      if (input.value.trim()) render()
    })
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'ArrowDown') {
        ev.preventDefault()
        select(selected + 1)
      } else if (ev.key === 'ArrowUp') {
        ev.preventDefault()
        select(selected - 1)
      } else if (ev.key === 'Enter') {
        const hit = results()[selected]
        if (hit) window.location.href = hit.href
      } else if (ev.key === 'Escape') {
        if (input.value) input.value = ''
        open(false)
        input.blur()
      }
    })
    document.addEventListener('click', (ev) => {
      if (!ev.target.closest('.search')) open(false)
    })
    document.addEventListener('keydown', (ev) => {
      const typing = ev.target.closest('input, textarea, select, [contenteditable]')
      if ((ev.key === '/' && !typing) || ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k')) {
        ev.preventDefault()
        input.focus()
        input.select()
      }
    })
  }

  // --- Diagrams ----------------------------------------------------------------------------------------
  const diagrams = [...document.querySelectorAll('pre.mermaid')]
  const mermaidUrl = body.dataset.mermaid
  if (diagrams.length && mermaidUrl) {
    diagrams.forEach((d) => (d.dataset.source = d.textContent))
    const draw = async () => {
      try {
        const { default: mermaid } = await import(mermaidUrl)
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'strict',
          theme: isDark() ? 'dark' : 'neutral',
          fontFamily: getComputedStyle(body).fontFamily,
        })
        diagrams.forEach((d) => {
          d.removeAttribute('data-processed')
          d.textContent = d.dataset.source
        })
        await mermaid.run({ nodes: diagrams })
      } catch {
        // Offline: the diagram stays readable as its source text.
      }
    }
    draw()
    window.addEventListener('docs-theme', draw)

    // Diagrams fit the column; a click shows one at full size.
    const zoom = (svg) => {
      const overlay = document.createElement('div')
      overlay.className = 'lightbox'
      overlay.setAttribute('role', 'dialog')
      overlay.setAttribute('aria-label', 'Diagram at full size (Esc closes)')
      const big = svg.cloneNode(true)
      big.removeAttribute('style')
      big.removeAttribute('width')
      overlay.append(big)
      const close = () => {
        overlay.remove()
        document.removeEventListener('keydown', onKey)
      }
      const onKey = (ev) => ev.key === 'Escape' && close()
      overlay.addEventListener('click', close)
      document.addEventListener('keydown', onKey)
      document.body.append(overlay)
    }
    diagrams.forEach((d) => {
      d.title = 'Click or press Enter to enlarge'
      d.tabIndex = 0
      const enlarge = () => {
        const svg = d.querySelector('svg')
        if (svg) zoom(svg)
      }
      d.addEventListener('click', enlarge)
      d.addEventListener('keydown', (ev) => ev.key === 'Enter' && !document.querySelector('.lightbox') && enlarge())
    })
  }
})()
