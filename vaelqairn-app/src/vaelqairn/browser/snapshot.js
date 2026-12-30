// What is on a page: its text, and everything visible that can be clicked or filled in, also inside open shadow
// roots (chat widgets live there). Runs in each frame; returns {info, nodes}, info[i] describing nodes[i].
// Values typed into fields are never read, only whether there is one.
() => {
  const MAX_ELEMENTS = 200
  const MAX_TEXT = 8000
  const clean = (s, n = 160) => (s || '').replace(/\s+/g, ' ').trim().slice(0, n)

  const roots = [document]
  for (let i = 0; i < roots.length; i++) for (const el of roots[i].querySelectorAll('*')) if (el.shadowRoot) roots.push(el.shadowRoot)

  const visible = (el) => {
    if (el.matches('input[type=file]')) return true // usually hidden behind a styled button
    if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false
    const box = el.getBoundingClientRect()
    return box.width > 1 && box.height > 1
  }

  const byId = (el, attribute) =>
    (el.getAttribute(attribute) || '')
      .split(/\s+/)
      .map((id) => id && el.getRootNode().getElementById?.(id)?.textContent)
      .filter(Boolean)
      .join(' ')

  // A label around its field contains what the field holds and offers.
  const labelText = (label) => {
    const copy = label.cloneNode(true)
    for (const inner of copy.querySelectorAll('textarea, select, script, style')) inner.remove()
    return copy.textContent
  }

  const nameOf = (el) => {
    const labels = [...(el.labels || [])].map(labelText).join(' ')
    const own = el.matches('input[type=submit], input[type=button]') ? el.value : el.matches('input, textarea, select') ? '' : el.innerText
    const image = el.querySelector?.('img[alt], svg title')
    return clean(
      el.getAttribute('aria-label') || byId(el, 'aria-labelledby') || labels || el.getAttribute('placeholder') || own || el.getAttribute('title') || image?.getAttribute?.('alt') || image?.textContent || '',
    )
  }

  const roleOf = (el) => {
    const role = el.getAttribute('role')
    if (el.matches('a[href]') && role !== 'button') return 'link'
    if (el.matches('select')) return 'select'
    if (el.matches('textarea')) return 'area'
    if (el.isContentEditable) return 'area'
    if (el.matches('input')) {
      const type = el.type
      if (type === 'file') return 'file'
      if (type === 'checkbox' || type === 'radio') return 'check'
      if (['submit', 'button', 'image', 'reset'].includes(type)) return 'button'
      return 'field'
    }
    return role === 'link' ? 'link' : 'button'
  }

  const forms = []
  const formOf = (el) => {
    const form = el.closest('form')
    if (!form) return ['', '']
    if (!forms.includes(form)) forms.push(form)
    return [`F${forms.indexOf(form) + 1}`, form.action && typeof form.action === 'string' ? form.action : location.href]
  }

  const isFilled = (el) => {
    if (el.matches('input[type=checkbox], input[type=radio]')) return el.checked
    if (el.matches('input[type=submit], input[type=button], button')) return false
    if (el.matches('input, textarea, select')) return !!el.value
    return el.isContentEditable && !!clean(el.innerText)
  }
  const optionsOf = (el) => (el.matches('select') ? [...el.options].filter((o) => !o.disabled && o.value).slice(0, 60).map((o) => clean(o.label)) : [])

  const selector =
    'a[href], button, input:not([type=hidden]), textarea, select, summary, [contenteditable=""], [contenteditable=true], [contenteditable=plaintext-only], [role=button], [role=link], [role=textbox][contenteditable], [role=tab], [role=menuitem]'
  const nodes = []
  const info = []
  for (const root of roots) {
    for (const el of root.querySelectorAll(selector)) {
      if (nodes.length >= MAX_ELEMENTS) break
      if (!visible(el)) continue
      const [form, action] = formOf(el)
      nodes.push(el)
      info.push({
        role: roleOf(el),
        name: nameOf(el),
        type: el.matches('input, button') ? el.type || '' : '',
        href: el.matches('a[href]') ? el.href : '',
        dom_id: el.id || '',
        field: el.getAttribute('name') || '',
        placeholder: clean(el.getAttribute('placeholder') || el.getAttribute('data-placeholder') || el.getAttribute('aria-placeholder')),
        autocomplete: el.getAttribute('autocomplete') || '',
        form,
        action,
        disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
        required: !!el.required || el.getAttribute('aria-required') === 'true',
        filled: isFilled(el),
        options: optionsOf(el),
      })
    }
  }

  const text = roots
    .map((r) => (r === document ? document.body?.innerText : [...r.children].map((c) => c.innerText || '').join('\n')) || '')
    .join('\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim()
  const site = document.querySelector('meta[property="og:site_name"]')?.getAttribute('content')
  const captcha = roots.some((r) => r.querySelector('iframe[src*="captcha" i], iframe[src*="challenges.cloudflare.com"], [class*="captcha" i], .cf-turnstile, img[alt*="captcha" i], input[name*="captcha" i]'))
  return { info: { elements: info, text: text.slice(0, MAX_TEXT), site: clean(site, 100), captcha }, nodes }
}
