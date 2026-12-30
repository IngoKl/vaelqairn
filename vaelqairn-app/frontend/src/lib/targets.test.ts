import { describe, expect, it } from 'vitest'

import { byApplication, chatBlockReason, configErrorText, defaultTargetName, isEmptyAccount, isTargetExport, missingEndpoint, modelListKey, searchTargets, surfaceOfConfigError, usageSummary } from './targets'

const connectors = [
  { type_id: 'openai_chat', kind: 'chat', display_name: 'OpenAI-Compatible Chat' },
  { type_id: 'mcp_server', kind: 'mcp', display_name: 'MCP Server' },
]

describe('chatBlockReason', () => {
  it('allows chat targets and explains the others', () => {
    expect(chatBlockReason({ connector_type: 'openai_chat' }, connectors)).toBe('')
    expect(chatBlockReason({ connector_type: 'mcp_server' }, connectors)).toMatch(/MCP server is not a chat system/)
    expect(chatBlockReason({ connector_type: 'gone' }, connectors)).toMatch(/"gone" is not installed/)
  })
})

describe('missingEndpoint', () => {
  const schema = { properties: { url: {}, model: {} } }
  it('names the empty endpoint field', () => {
    expect(missingEndpoint(schema, { url: '  ' })).toBe('url')
    expect(missingEndpoint(schema, { url: 'http://x' })).toBeNull()
    expect(missingEndpoint({ properties: { base_url: {} } }, {})).toBe('base_url')
    expect(missingEndpoint({ properties: { mode: {} } }, {})).toBeNull()
  })
})

describe('usageSummary', () => {
  it('lists what is used, in words', () => {
    expect(usageSummary({ runs: 0, chats: 0, projects: 0 })).toBe('')
    expect(usageSummary({ runs: 1, chats: 0, projects: 0 })).toBe('1 run')
    expect(usageSummary({ runs: 12, chats: 3, projects: 2 })).toBe('12 runs, 3 chats and 2 projects')
  })
})

describe('isEmptyAccount', () => {
  it('finds a second account that is on without a login, which saving would drop', () => {
    expect(isEmptyAccount({ config: {} })).toBe(true)
    expect(isEmptyAccount({ config: { auth_token: '', auth_username: null } })).toBe(true)
    expect(isEmptyAccount({ config: { auth_token: 'x' } })).toBe(false)
    expect(isEmptyAccount(null)).toBe(false)
  })
})

describe('isTargetExport', () => {
  it('recognizes the export format', () => {
    expect(isTargetExport({ vaelqairn_target: 1, name: 'x', connector_type: 'mock', config: {} })).toBe(true)
    expect(isTargetExport({ name: 'set', prompts: [] })).toBe(false)
    expect(isTargetExport([1, 2])).toBe(false)
    expect(isTargetExport(null)).toBe(false)
  })
})

describe('surfaceOfConfigError', () => {
  const chat = { properties: { url: {}, timeout_s: {} } }
  const mcp = { properties: { url: {}, bearer_token: {} } }
  const err = (...keys: string[]) => keys.map((k) => ({ loc: ['body', k], msg: 'bad' }))

  it('keeps the open surface when its schema has the failing fields', () => {
    expect(surfaceOfConfigError(err('url'), [chat, mcp], 1)).toBe(1)
  })

  it('finds the surface whose schema has the failing fields', () => {
    expect(surfaceOfConfigError(err('bearer_token'), [chat, mcp], 0)).toBe(1)
    expect(surfaceOfConfigError(err('timeout_s', 'url'), [mcp, chat], 0)).toBe(1)
  })

  it('takes the surface the error location names', () => {
    const named = [{ loc: ['body', 'surfaces', 1, 'config', 'url'], msg: 'bad', surface: 'Surface 2 (Docs)' }]
    expect(surfaceOfConfigError(named, [chat, mcp], 0)).toBe(1)
    expect(surfaceOfConfigError([{ loc: ['surfaces', 0, 'second_account', 'config', 'api_key'], msg: 'bad' }], [chat, mcp], 1)).toBe(0)
  })

  it('is -1 for other errors or unknown fields', () => {
    expect(surfaceOfConfigError('Mark exactly one surface as the primary', [chat], 0)).toBe(-1)
    expect(surfaceOfConfigError(err('nope'), [chat, mcp], 0)).toBe(-1)
  })
})

describe('configErrorText', () => {
  it('labels validation errors with the field titles', () => {
    const schema = { properties: { timeout_s: { title: 'Timeout (s)' } } }
    expect(configErrorText([{ loc: ['timeout_s'], msg: 'Input should be greater than or equal to 1' }], schema)).toBe('Timeout (s): Input should be greater than or equal to 1')
    expect(configErrorText([{ loc: ['top_p'], msg: 'bad' }], schema)).toBe('Top P: bad')
    expect(configErrorText('plain message', schema)).toBeNull()
    expect(configErrorText([{ loc: ['body', 'defaults', 'timeout_s'], msg: 'bad' }], schema)).toBe('Default Pacing › Timeout (s): bad')
    // A surface's path is dropped: the message names the field in that surface's form.
    expect(configErrorText([{ loc: ['body', 'surfaces', 1, 'config', 'timeout_s'], msg: 'bad' }], schema)).toBe('Timeout (s): bad')
    expect(configErrorText([{ loc: ['surfaces', 1, 'second_account', 'config', 'timeout_s'], msg: 'bad' }], schema)).toBe('Second Account › Timeout (s): bad')
  })
})

describe('modelListKey', () => {
  it('changes only with the address, credentials and headers', () => {
    const base = { base_url: 'http://x/v1', api_key: 'k', model: 'a', temperature: 0.2 }
    expect(modelListKey({ ...base, model: 'b', temperature: 1 })).toBe(modelListKey(base))
    expect(modelListKey({ ...base, base_url: 'http://y/v1' })).not.toBe(modelListKey(base))
    expect(modelListKey({ ...base, headers: { 'X-Org': '1' } })).not.toBe(modelListKey(base))
    expect(modelListKey({ ...base, api_key_header: 'X-Key' })).not.toBe(modelListKey(base))
    // the OpenAI-compatible connector's own header fields, and how the endpoint is reached
    expect(modelListKey({ ...base, secret_headers: { 'X-Api-Key': 'k2' } })).not.toBe(modelListKey(base))
    expect(modelListKey({ ...base, extra_headers: { 'OpenAI-Organization': 'org' } })).not.toBe(modelListKey(base))
    expect(modelListKey({ ...base, verify_tls: false })).not.toBe(modelListKey(base))
    expect(modelListKey({ ...base, proxy_url: 'http://127.0.0.1:8080' })).not.toBe(modelListKey(base))
  })
})

describe('searchTargets', () => {
  const base = { notes: '', connector_type: 'openai_chat', config: {} as Record<string, unknown> }
  const list = [
    { ...base, name: 'Support Bot', config: { base_url: 'http://staging.example/v1', model: 'small-1' } },
    { ...base, name: 'Judge', notes: 'grades replies', connector_type: 'mcp_server', config: { url: 'http://prod.example/mcp' } },
  ]
  const names = (q: string) => searchTargets(list, q, connectors).map((t) => t.name)

  it('matches every word in the name, notes, address, model or connector', () => {
    expect(names('')).toEqual(['Support Bot', 'Judge'])
    expect(names('STAGING small')).toEqual(['Support Bot'])
    expect(names('mcp server')).toEqual(['Judge'])
    expect(names('grades')).toEqual(['Judge'])
    expect(names('support prod')).toEqual([])
  })
})

describe('defaultTargetName', () => {
  it('is the host of the address, else the connector', () => {
    expect(defaultTargetName({ url: 'https://bot.example.com:8443/api/chat?x=1' }, 'HTTP Chat')).toBe('bot.example.com:8443')
    expect(defaultTargetName({ base_url: 'http://127.0.0.1:11434/v1' }, 'OpenAI')).toBe('127.0.0.1:11434')
    for (const url of ['', 'localhost:8000', '${ENV:BOT_URL}', 'not a url']) expect(defaultTargetName({ url }, 'HTTP Chat')).toBe('HTTP Chat')
  })
})

describe('byApplication', () => {
  it('groups by application whatever its case, and puts the others last', () => {
    const t = (name: string, application?: string) => ({ name, application })
    const groups = byApplication([t('a'), t('b', 'Shop'), t('c', 'Desk'), t('d', ' shop '), t('e', '')])
    expect(groups.map((g) => [g.application, g.targets.map((x) => x.name).join('')])).toEqual([
      ['Shop', 'bd'],
      ['Desk', 'c'],
      ['', 'ae'],
    ])
    expect(byApplication([])).toEqual([])
  })
})
