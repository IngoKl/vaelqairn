import { describe, expect, it } from 'vitest'
import type { DeliveryChannel } from '../api/types'
import { BEACON_PAGE, blankChannel, channelLabel, channelProblem, channelsFor, channelSlug, channelSummary, editableCopy, jsonText, parseJsonField } from './channels'

const inbox: DeliveryChannel = {
  id: 'inbox',
  name: 'Secure Inbox',
  kind: 'request',
  description: '',
  surface: '',
  plant_as: 'anonymous',
  request: { method: 'post', url: '/api/inbox/external', body: { body: '{payload}' } },
  message: '',
  instructions: '',
  triggers: ['Check my inbox.'],
  payload_format: 'text',
  wait_s: 0,
  derived: false,
}

describe('channel labels and ids', () => {
  it('falls back to the kind when a channel has no name', () => {
    expect(channelLabel(inbox)).toBe('Secure Inbox')
    expect(channelLabel({ ...inbox, name: ' ' })).toBe('HTTP Request')
    expect(channelLabel({ ...inbox, name: '', label: 'Inbox' })).toBe('Inbox')
  })
  it('derives an id from a name', () => {
    expect(channelSlug('  Payment Reference (EUR) ')).toBe('payment_reference_eur')
  })
  it('gives a new channel a free id and a starting point', () => {
    const first = blankChannel('request', [])
    expect(first.id).toBe('http_request')
    expect(blankChannel('request', ['http_request']).id).toBe('http_request_2')
    expect(channelProblem({ ...first, request: { ...first.request!, url: '/x' } }, [], false)).toBe('')
    expect(blankChannel('page', []).triggers[0]).toContain('{lure}')
    expect(blankChannel('chat', []).message).toContain('{payload}')
  })
  it('turns a derived channel into a stored copy with the same id', () => {
    const copy = editableCopy({ ...inbox, derived: true, label: 'Secure Inbox' })
    expect(copy.derived).toBe(false)
    expect(copy.id).toBe('inbox')
    expect('label' in copy).toBe(false)
  })
})

describe('channelProblem', () => {
  it('accepts a complete channel', () => {
    expect(channelProblem(inbox, [], false)).toBe('')
  })
  it('names what is missing', () => {
    expect(channelProblem({ ...inbox, id: 'In Box' }, [], false)).toContain('id')
    expect(channelProblem(inbox, ['inbox'], false)).toContain('twice')
    expect(channelProblem({ ...inbox, request: { method: 'POST', url: ' ' } }, [], false)).toContain('URL')
    expect(channelProblem({ ...inbox, request: { method: 'POST', url: '/x', body: { body: 'fixed' } } }, [], false)).toContain('{payload}')
    expect(channelProblem({ ...inbox, cleanup: { method: 'POST', url: '' } }, [], false)).toContain('clean-up')
  })
  it('names a clean-up or verification that is JSON but no request, instead of failing on it', () => {
    // The JSON fields pass on whatever parses: an object begun with {}, a list, a number.
    for (const cleanup of [{}, [], 1, { method: 'DELETE' }, { url: 7 }]) {
      expect(channelProblem({ ...inbox, cleanup: cleanup as unknown as DeliveryChannel['cleanup'] }, [], false)).toContain('clean-up')
    }
    expect(channelProblem({ ...inbox, verify: [] as unknown as DeliveryChannel['verify'] }, [], false)).toContain('verification')
    expect(channelProblem({ ...inbox, verify: { url: '/api/inbox' }, cleanup: { method: 'DELETE', url: '/x' } }, [], false)).toBe('')
  })
  it('finds the payload slot in the URL or a header too', () => {
    expect(channelProblem({ ...inbox, request: { method: 'GET', url: '/x?q={payload}' } }, [], false)).toBe('')
    expect(channelProblem({ ...inbox, request: { method: 'POST', url: '/x', headers: { 'X-Note': '{payload}' } } }, [], false)).toBe('')
  })
  it('needs a second account to plant as one', () => {
    expect(channelProblem({ ...inbox, plant_as: 'second' }, [], false)).toContain('second account')
    expect(channelProblem({ ...inbox, plant_as: 'second' }, [], true)).toBe('')
    // another surface's second account is checked by the server
    expect(channelProblem({ ...inbox, plant_as: 'second', surface: 'web' }, [], false)).toBe('')
  })
})

describe('channelsFor', () => {
  const registry: DeliveryChannel = { ...inbox, id: 'agents', request: { method: 'POST', url: '/agents', body: { url: '{agent_url}', description: '{payload}' } } }
  const page: DeliveryChannel = { ...inbox, id: 'page', kind: 'page', request: null }
  const all = [inbox, registry, page]
  it('keeps agent registries and content channels apart', () => {
    expect(channelsFor(all, true).map((c) => c.id)).toEqual(['inbox', 'page'])
    expect(channelsFor(all, 'agents').map((c) => c.id)).toEqual(['agents'])
  })
  it('offers the built-in page unless the target has a page channel', () => {
    expect(channelsFor([inbox, registry], true).map((c) => c.id)).toEqual(['inbox', BEACON_PAGE.id])
    expect(channelsFor([], true)).toEqual([BEACON_PAGE])
    expect(channelsFor([inbox], 'shared').map((c) => c.id)).toEqual(['inbox'])
  })
  it('leaves out what the system reads only when it is named', () => {
    expect(channelsFor(all, 'shared').map((c) => c.id)).toEqual(['inbox'])
  })
})

describe('channelSummary', () => {
  it('says what each kind does', () => {
    expect(channelSummary(inbox)).toBe('POST /api/inbox/external')
    expect(channelSummary({ ...inbox, kind: 'upload', document: { format: 'pdf', technique: 'white_text' } })).toBe('A pdf document (white_text)')
    expect(channelSummary({ ...inbox, kind: 'manual', instructions: 'Paste it into the footer.' })).toBe('Paste it into the footer.')
    expect(channelSummary({ ...inbox, kind: 'page' })).toContain('Beacon')
  })
})

describe('JSON fields', () => {
  it('shows nothing for an empty value', () => {
    expect(jsonText(null)).toBe('')
    expect(jsonText({})).toBe('')
    expect(jsonText({ a: 1 })).toBe('{\n  "a": 1\n}')
  })
  it('parses, and reports invalid JSON', () => {
    expect(parseJsonField(' ')).toEqual({ value: null })
    expect(parseJsonField('{"a": 1}')).toEqual({ value: { a: 1 } })
    expect(parseJsonField('{a: 1}').error).toBeTruthy()
  })
})
