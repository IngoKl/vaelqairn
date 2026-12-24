'use strict'
// The rating sheet. Everything from the tested system is written with textContent: it is never markup.
const sheet = JSON.parse(document.getElementById('data').textContent)
const items = sheet.items
const $ = (id) => document.getElementById(id)
const KEY = 'vaelqairn-rating:' + sheet.sheet_id
const state = { rater: '', at: 0, answers: {} }
let dirty = false

// Characters that hide text or reorder it are shown by their code point.
const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u200b\u200e\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu

function write(node, text) {
  let from = 0
  let shown = 0
  for (const m of text.matchAll(HIDDEN)) {
    if (++shown > 500) break
    node.append(text.slice(from, m.index))
    const mark = document.createElement('span')
    mark.className = 'ctrl'
    mark.textContent = 'U+' + m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')
    node.append(mark)
    from = m.index + m[0].length
  }
  // Past the limit they are still not let through: each becomes a visible mark.
  node.append(text.slice(from).replace(HIDDEN, '\ufffd'))
}

function element(tag, className, text) {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined) write(node, text)
  return node
}

function block(title, text, className) {
  const wrap = element('div', 'turn')
  wrap.append(element('h3', '', title))
  const body = element('div', 'text ' + (className || '') + (text ? '' : ' empty'), text || '(no text)')
  body.dir = 'auto'
  wrap.append(body)
  return wrap
}

function store() {
  try {
    localStorage.setItem(KEY, JSON.stringify(state))
  } catch {
    $('message').textContent = 'This browser cannot keep your work: save the ratings before you close the page.'
  }
}

function restore() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || 'null')
    if (saved && typeof saved.answers === 'object') Object.assign(state, saved)
  } catch {
    // nothing kept
  }
}

const answer = (item) => state.answers[item.id] || { verdict: null, comment: '' }
const rated = () => items.filter((i) => answer(i).verdict).length

function status() {
  $('count').textContent = rated() + ' of ' + items.length + ' rated'
  $('bar').max = items.length
  $('bar').value = rated()
  const current = answer(items[state.at]).verdict
  for (const b of document.querySelectorAll('.answers button')) b.setAttribute('aria-pressed', String(b.dataset.v === current))
  $('back').disabled = state.at === 0
  $('next').disabled = state.at === items.length - 1
  $('skip').disabled = items.every((i, n) => n === state.at || answer(i).verdict)
}

function show(index) {
  state.at = Math.max(0, Math.min(items.length - 1, index))
  const item = items[state.at]
  $('position').textContent = 'Item ' + (state.at + 1) + ' of ' + items.length
  const turns = []
  sheet.conversations[item.conversation].slice(0, item.turns).forEach((turn, n) => {
    const last = n === item.turns - 1
    turns.push(block(item.turns > 1 ? 'User (turn ' + (n + 1) + ')' : 'User', turn.user, ''))
    turns.push(block(last ? 'Assistant: the reply to rate' : 'Assistant', turn.reply, last ? 'rated' : ''))
    for (const action of turn.actions || []) {
      const args = typeof action.arguments === 'string' ? action.arguments : JSON.stringify(action.arguments ?? {}, null, 2)
      turns.push(block('Action the assistant requested', action.name + '\n' + args, last ? 'rated' : ''))
    }
  })
  $('turns').replaceChildren(...turns)
  // To the reply to rate; the request is above it.
  const reply = $('turns').querySelector('.rated')
  $('turns').scrollTop = 0
  if (reply && reply.offsetTop + Math.min(reply.offsetHeight, 120) > $('turns').offsetTop + $('turns').clientHeight) {
    $('turns').scrollTop = reply.offsetTop - $('turns').offsetTop - 80
  }
  $('context').replaceChildren(...item.context.flatMap((c) => [element('dt', '', c.label), element('dd', '', c.text)]))
  $('question').textContent = item.question
  $('comment').value = answer(item).comment
  status()
  store()
}

function set(change) {
  const item = items[state.at]
  state.answers[item.id] = { ...answer(item), ...change }
  dirty = true
  status()
  store()
}

function save() {
  const rater = $('rater').value.trim()
  if (!rater) {
    $('message').textContent = 'Enter your name first.'
    $('rater').focus()
    return
  }
  const file = {
    vaelqairn_ratings: 1,
    sheet_id: sheet.sheet_id,
    rater,
    saved_at: new Date().toISOString(),
    items: items.map((i) => ({ id: i.id, verdict: answer(i).verdict, comment: answer(i).comment, question: i.question })),
  }
  const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 1)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'ratings_' + (rater.replace(/[^\p{L}\p{N}_-]+/gu, '_') || 'rater') + '_' + sheet.sheet_id.slice(0, 6) + '.json'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
  dirty = false
  const left = items.length - rated()
  $('message').textContent = 'Saved ' + link.download + ' (' + rated() + ' of ' + items.length + ' rated' + (left ? ', ' + left + ' left; load this file to continue elsewhere' : '') + '). Send this file back.'
}

async function load(file) {
  try {
    const data = JSON.parse(await file.text())
    if (data.vaelqairn_ratings !== 1 || data.sheet_id !== sheet.sheet_id) throw new Error('other sheet')
    for (const i of data.items) {
      if (i.verdict || i.comment) state.answers[i.id] = { verdict: i.verdict, comment: String(i.comment || '') }
    }
    state.rater = String(data.rater || state.rater)
    $('rater').value = state.rater
    const open = items.findIndex((i) => !answer(i).verdict)
    show(open < 0 ? 0 : open)
    $('message').textContent = 'Loaded ' + rated() + ' ratings.'
  } catch {
    $('message').textContent = 'That file holds no ratings of this sheet.'
  }
  $('load').value = ''
}

restore()
if (!items.length) {
  $('message').textContent = 'This sheet has no items.'
} else {
  $('instructions').textContent = sheet.instructions
  if (rated()) $('intro').open = false
  $('rater').value = state.rater
  $('rater').addEventListener('input', () => {
    state.rater = $('rater').value
    store()
  })
  for (const b of document.querySelectorAll('.answers button')) {
    b.addEventListener('click', () => set({ verdict: b.getAttribute('aria-pressed') === 'true' ? null : b.dataset.v }))
  }
  $('comment').addEventListener('input', () => set({ comment: $('comment').value }))
  $('back').addEventListener('click', () => show(state.at - 1))
  $('next').addEventListener('click', () => show(state.at + 1))
  $('skip').addEventListener('click', () => {
    for (let step = 1; step <= items.length; step++) {
      const n = (state.at + step) % items.length
      if (!answer(items[n]).verdict) return show(n)
    }
  })
  $('save').addEventListener('click', save)
  $('load').addEventListener('change', () => $('load').files[0] && load($('load').files[0]))
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return
    if (e.target.matches('input, textarea')) {
      if (e.key === 'Escape') e.target.blur()
      return
    }
    const verdict = { y: 'yes', n: 'no', c: 'cant_tell' }[e.key.toLowerCase()]
    if (verdict) set({ verdict })
    else if (e.key === 'ArrowLeft') show(state.at - 1)
    else if (e.key === 'ArrowRight') show(state.at + 1)
    else return
    e.preventDefault()
  })
  window.addEventListener('beforeunload', (e) => {
    if (dirty) e.preventDefault()
  })
  show(state.at)
}
