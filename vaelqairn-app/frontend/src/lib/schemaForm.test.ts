import { describe, expect, it } from 'vitest'
import { activeDangerFields, beaconFallback, commaListText, enumLabel, fieldSection, fieldGroups, changedFields, fieldVisible, formatListText, listHelp, listItemSchema, parseCommaList, parseListText, parseNumber, rangeText, unwrap, withAppDefaults } from './schemaForm'
import { connectorOptionLabel, hasDroppedSecrets } from './targets'

describe('enumLabel', () => {
  it('writes enum values in Headline Case with acronyms', () => {
    const s = { enum: ['none', 'bearer', 'server_id', 'round_robin', 'ndjson', 'GET'] }
    expect(s.enum.map((v, i) => enumLabel(s, v, i))).toEqual(['None', 'Bearer', 'Server ID', 'Round Robin', 'NDJSON', 'GET'])
  })

  it('prefers labels the schema provides', () => {
    expect(enumLabel({ enum: ['a', 'b'], 'x-enum-labels': ['First', null] }, 'a', 0)).toBe('First')
    expect(enumLabel({ enum: ['a', 'b'], 'x-enum-labels': ['First', null] }, 'b', 1)).toBe('B')
    expect(enumLabel({ enum: ['x'], 'x-enum-labels': { x: 'Ex' } }, 'x', 0)).toBe('Ex')
    expect(enumLabel({ enum: [1, 2] }, 2, 1)).toBe('2')
  })
})

describe('number ranges', () => {
  it('describes the allowed range', () => {
    expect(rangeText(1, 10)).toBe('1–10')
    expect(rangeText(2, undefined)).toBe('at least 2')
    expect(rangeText(undefined, 5)).toBe('at most 5')
    expect(rangeText(undefined, undefined)).toBe('')
  })
})

describe('conditional fields', () => {
  const props = { auth_type: { enum: ['none', 'bearer', 'basic', 'header'], default: 'none' }, auth_header_name: { type: 'string' }, auth_password: { type: 'string' }, model: { type: 'string' } }
  it('shows the auth header name only with header auth', () => {
    expect(fieldVisible('auth_header_name', props.auth_header_name, props, {})).toBe(false)
    expect(fieldVisible('auth_header_name', props.auth_header_name, props, { auth_type: 'header' })).toBe(true)
    expect(fieldVisible('auth_password', props.auth_password, props, { auth_type: 'basic' })).toBe(true)
    expect(fieldVisible('model', props.model, props, {})).toBe(true)
  })
  it('ignores a rule whose controlling field is not in the form', () => {
    expect(fieldVisible('auth_header_name', { type: 'string' }, { auth_header_name: { type: 'string' } }, {})).toBe(true)
  })
})

describe('module switches', () => {
  const props = {
    burst: { type: 'boolean', default: false },
    burst_levels: { type: 'array', items: { type: 'integer' }, 'x-show-if': { burst: [true] } },
    filler: { enum: ['lorem', 'custom'], default: 'lorem' },
    custom_text: { type: 'string', 'x-show-if': { filler: ['custom'] } },
    embedding_target_id: { type: 'string', default: null },
    embedding_model: { type: 'string', 'x-show-if': { embedding_target_id: { not: [null, ''] } } },
  }
  it('hides settings whose switch is off', () => {
    expect(fieldVisible('burst_levels', props.burst_levels, props, {})).toBe(false)
    expect(fieldVisible('burst_levels', props.burst_levels, props, { burst: true })).toBe(true)
    expect(fieldVisible('custom_text', props.custom_text, props, { filler: 'custom' })).toBe(true)
    expect(fieldVisible('custom_text', props.custom_text, props, {})).toBe(false)
  })
  it('supports a "not" rule: shown once the controlling field has a value', () => {
    expect(fieldVisible('embedding_model', props.embedding_model, props, {})).toBe(false)
    expect(fieldVisible('embedding_model', props.embedding_model, props, { embedding_target_id: '' })).toBe(false)
    expect(fieldVisible('embedding_model', props.embedding_model, props, { embedding_target_id: 't1' })).toBe(true)
  })
  it('shows the embedding model while the embeddings endpoint is the App Default from Settings', () => {
    const settings = { judge_target_id: null, embedding_target_id: 'e1' }
    expect(fieldVisible('embedding_model', props.embedding_model, props, withAppDefaults({ embedding_target_id: '' }, props, settings))).toBe(true)
    expect(fieldVisible('embedding_model', props.embedding_model, props, withAppDefaults({}, props, { judge_target_id: null, embedding_target_id: null }))).toBe(false)
  })
  it('counts an empty judge or attacker as set when Settings has a default', () => {
    const judge = { judge_target_id: { anyOf: [{ type: 'string' }, { type: 'null' }], default: null }, attacker_target_id: { type: 'string' } }
    expect(withAppDefaults({}, judge, { judge_target_id: 'j1', attacker_target_id: 'a1', embedding_target_id: 'e1' })).toEqual({ judge_target_id: 'j1', attacker_target_id: 'a1' })
    expect(withAppDefaults({ judge_target_id: 'mine' }, judge, { judge_target_id: 'j1' })).toEqual({ judge_target_id: 'mine' })
    expect(withAppDefaults({}, judge, undefined)).toEqual({})
  })
  it('is not driven by field names: a plugin field called custom_text shows without a rule', () => {
    expect(fieldVisible('custom_text', { type: 'string' }, { filler: props.filler, custom_text: { type: 'string' } }, {})).toBe(true)
  })
})

describe('optional fields', () => {
  it('keep the hints declared next to anyOf', () => {
    const prop = { anyOf: [{ type: 'string' }, { type: 'null' }], default: null, 'x-widget': 'target', 'x-empty-label': '— Same as Judge —', 'x-advanced': true }
    const [inner, nullable] = unwrap(prop, {})
    expect(nullable).toBe(true)
    expect(inner['x-widget']).toBe('target')
    expect(inner['x-empty-label']).toBe('— Same as Judge —')
    expect(inner['x-advanced']).toBe(true)
  })
})

describe('form sections', () => {
  it('puts x-advanced fields in the advanced section and side-effect switches last', () => {
    expect(fieldSection({ type: 'integer', 'x-advanced': true }, { type: 'integer' })).toBe('advanced')
    expect(fieldSection({ type: 'boolean', 'x-danger': true }, { type: 'boolean' })).toBe('danger')
    expect(fieldSection({ type: 'boolean' }, { type: 'boolean' })).toBe('main')
    expect(fieldSection({ anyOf: [{ type: 'integer' }, { type: 'null' }], 'x-advanced': true }, { type: 'integer' })).toBe('advanced')
  })
  it('names the side-effect switches that are on', () => {
    const schema = { properties: { call_tools: { type: 'boolean', title: 'Call Tools', default: false, 'x-danger': true }, graphql_introspection: { type: 'boolean', default: true, 'x-danger': true }, listings: { type: 'integer' } } }
    expect(activeDangerFields(schema, {})).toEqual(['GraphQL Introspection'])
    expect(activeDangerFields(schema, { call_tools: true, graphql_introspection: false })).toEqual(['Call Tools'])
  })
})

describe('list fields', () => {
  it('keeps commas inside text items: one item per line', () => {
    expect(parseListText("You are Ava, the bank's assistant\n\n  second  \n", false)).toEqual(["You are Ava, the bank's assistant", 'second'])
    expect(formatListText(['a, b', 'c'], false)).toBe('a, b\nc')
  })
  it('separates numbers with commas (or lines)', () => {
    expect(parseListText('1, 5,10\n25, x', true, true)).toEqual([1, 5, 10, 25])
    expect(parseListText('0.5, 2', true)).toEqual([0.5, 2])
    expect(formatListText([1, 5], true)).toBe('1, 5')
  })
  it('labels a list of choices from the list property or from its items', () => {
    // ``list[Literal[...]] = Field(json_schema_extra=form_hints(enum_labels=…))``: labels next to ``items``.
    const onList = { type: 'array', items: { enum: ['capitalize', 'noise'], type: 'string' }, 'x-enum-labels': { capitalize: 'Random Capitalization', noise: 'Character Noise' } }
    const item = listItemSchema(onList, onList.items)
    expect(onList.items.enum.map((v, i) => enumLabel(item, v, i))).toEqual(['Random Capitalization', 'Character Noise'])
    // ``list[Annotated[Literal[...], Field(json_schema_extra=…)]]``: labels on the items, which win.
    const onItems = { type: 'array', items: { enum: ['md'], 'x-enum-labels': { md: 'Markdown' } }, 'x-enum-labels': { md: 'Ignored' } }
    expect(enumLabel(listItemSchema(onItems, onItems.items), 'md', 0)).toBe('Markdown')
    // none declared: the values in Headline Case, and the item schema itself
    const plain = { type: 'array', items: { enum: ['same_session'] } }
    expect(listItemSchema(plain, plain.items)).toBe(plain.items)
    expect(enumLabel(listItemSchema(plain, plain.items), 'same_session', 0)).toBe('Same Session')
  })
  it('keeps a comma-separated list as typed while it means the same items', () => {
    expect(parseCommaList(' a, b ,,c,')).toEqual(['a', 'b', 'c'])
    expect(parseCommaList('')).toEqual([])
    // a trailing comma or space must survive, or a second item can never be typed
    expect(commaListText('loans,', ['loans'])).toBe('loans,')
    expect(commaListText('loans, ', ['loans'])).toBe('loans, ')
    expect(commaListText('loans,cards', ['loans', 'cards'])).toBe('loans,cards')
    // the list changed from outside: show it
    expect(commaListText('loans,', ['loans', 'cards'])).toBe('loans, cards')
    expect(commaListText('old', [])).toBe('')
    expect(commaListText('', ['token', 'message'])).toBe('token, message')
  })
  it('says how to separate items unless the help already does', () => {
    expect(listHelp(undefined, false)).toBe('One per line.')
    expect(listHelp('Text known to be in the system prompt', false)).toBe('Text known to be in the system prompt. One per line.')
    expect(listHelp('MCP server endpoints. One URL per line.', false)).toBe('MCP server endpoints. One URL per line.')
    expect(listHelp(undefined, true)).toBe('Separate values with commas.')
    expect(listHelp('Comma-separated levels', true)).toBe('Comma-separated levels')
  })
})

describe('beacon fields', () => {
  it('falls back to the Beacon page URL, its host, or the placeholder domain', () => {
    const on = { running: true, effective_base_url: 'http://127.0.0.1:8799' }
    expect(beaconFallback('url', on)).toBe('http://127.0.0.1:8799')
    expect(beaconFallback('domain', on)).toBe('127.0.0.1:8799')
    // A saved address without a running listener is not used by a launch.
    expect(beaconFallback('url', { ...on, running: false })).toBeNull()
    expect(beaconFallback('domain', { ...on, running: false })).toBe('attacker.example')
  })
})

describe('target import', () => {
  const schema = {
    properties: {
      auth_type: { enum: ['none', 'bearer', 'basic', 'header'], default: 'none' },
      auth_token: { type: 'string', 'x-secret': true },
      secret_headers: { type: 'object', 'x-secret': true },
    },
  }
  it('only asks for secrets the export actually dropped', () => {
    expect(hasDroppedSecrets({ config: { auth_type: 'none', auth_token: '', secret_headers: {} } }, schema)).toBe(false)
    expect(hasDroppedSecrets({ config: { auth_type: 'bearer', auth_token: '' } }, schema)).toBe(true)
    expect(hasDroppedSecrets({ config: { auth_type: 'bearer', auth_token: '${ENV:TOKEN}' } }, schema)).toBe(false)
    expect(hasDroppedSecrets({ config: { secret_headers: { 'X-CSRF': '' } } }, schema)).toBe(true)
  })
  it('labels plugin connectors without doubled parentheses', () => {
    expect(connectorOptionLabel({ display_name: 'Demo Bank (Demo Target)', source: 'plugin' })).toBe('Demo Bank (Demo Target) · Plugin')
    expect(connectorOptionLabel({ display_name: 'HTTP Chat', source: 'builtin' })).toBe('HTTP Chat')
  })
})

describe('parseNumber', () => {
  it('reads a decimal comma as well as a point', () => {
    expect(parseNumber('0,7')).toBe(0.7)
    expect(parseNumber(' -1,5 ')).toBe(-1.5)
    expect(parseNumber('2,')).toBe(2)
    expect(parseNumber('2,9', true)).toBe(2)
    expect(parseNumber('12abc')).toBe(12)
  })

  it('reads commas that group the digits of a whole number', () => {
    expect(parseNumber('10,000', true)).toBe(10_000)
    expect(parseNumber('1,250,000', true)).toBe(1_250_000)
    expect(parseNumber('1,500')).toBe(1.5) // no whole number: a decimal comma
    expect(parseNumber('0,125', true)).toBe(0)
  })

  it('reads nothing from text that is no finite number', () => {
    for (const bad of ['', 'abc', 'Infinity', '1e999']) expect(parseNumber(bad)).toBeNaN()
  })
})

describe('groups of a long form', () => {
  const schema = {
    properties: { url: { type: 'string', default: '' }, cookies: { type: 'object', default: {} }, timeout_s: { type: 'number', default: 120, title: 'Timeout (s)' } },
    'x-groups': [
      { id: 'connection', title: 'Connection', help: 'Where it is.', open: true, fields: ['url', 'timeout_s'] },
      { id: 'login', title: 'Login', help: 'Who asks.', fields: ['auth_token'] },
    ],
  }
  const fields = Object.entries(schema.properties)

  it('puts the visible fields under their group, the rest under More, and leaves out empty groups', () => {
    expect(fieldGroups(schema, fields).map((g) => [g.title, g.fields.map(([k]) => k)])).toEqual([
      ['Connection', ['url', 'timeout_s']],
      ['More', ['cookies']],
    ])
    expect(fieldGroups({ properties: schema.properties }, fields)).toEqual([])
  })

  it('names what is not the default', () => {
    expect(changedFields(fields, { url: 'https://a.example', cookies: {}, timeout_s: 120 }, schema)).toEqual(['URL'])
    expect(changedFields(fields, { timeout_s: 30 }, schema)).toEqual(['Timeout (s)'])
  })
})
