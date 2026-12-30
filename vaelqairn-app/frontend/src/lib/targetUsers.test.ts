import { describe, expect, it } from 'vitest'
import type { ConnectorInfo, JSONSchema, Surface } from '../api/types'
import { loginFields, loginSchema, usersOf } from './targetUsers'

const text = (extra: JSONSchema = {}): JSONSchema => ({ type: 'string', default: '', ...extra })
const dict: JSONSchema = { type: 'object', additionalProperties: { type: 'string' } }

const bank = {
  type_id: 'bank',
  credential_fields: ['username', 'password'],
  config_schema: { properties: { base_url: text(), username: text({ default: 'alex' }), password: text({ default: 'alex123', 'x-secret': true }) } },
} as unknown as ConnectorInfo
const http = {
  type_id: 'http_chat',
  credential_fields: ['auth_username', 'auth_password', 'auth_token', 'cookies'],
  config_schema: {
    'x-groups': [{ id: 'login', title: 'Login', help: '', fields: ['auth_type', 'auth_token'] }],
    properties: { auth_type: text({ default: 'none' }), auth_token: text({ 'x-secret': true }), auth_username: text(), auth_password: text({ 'x-secret': true }), cookies: { ...dict, 'x-secret': true } },
  },
} as unknown as ConnectorInfo
const model = { type_id: 'openai_chat', credential_fields: ['api_key'], config_schema: { properties: { api_key: text({ 'x-secret': true }) } } } as unknown as ConnectorInfo
const all = [bank, http, model]

const surface = (connector_type: string, config: Record<string, unknown>, second: [string, Record<string, unknown>] | null = null, kind = 'chat') =>
  ({ kind, connector_type, config, second_account: second && { label: second[0], config: second[1] } }) as unknown as Surface

describe('loginFields', () => {
  it('shows what the auth type uses', () => {
    expect(loginFields(http, { auth_type: 'none' })).toEqual(['cookies'])
    expect(loginFields(http, { auth_type: 'bearer' })).toEqual(['auth_token', 'cookies'])
    expect(loginFields(http, { auth_type: 'basic' })).toEqual(['auth_username', 'auth_password', 'cookies'])
  })
  it('shows what a login request takes from the user', () => {
    const setup_requests = [{ body: { user: '{{auth_username}}', pass: '{{auth_password}}' } }]
    expect(loginFields(http, { auth_type: 'none', setup_requests })).toEqual(['auth_username', 'auth_password', 'cookies'])
  })
  it('never hides a value that is stored for either user', () => {
    expect(loginFields(http, { auth_type: 'none', auth_token: '********' })).toContain('auth_token')
    expect(loginFields(http, { auth_type: 'none' }, { label: 'Sam', config: { auth_token: '********' } })).toContain('auth_token')
  })
})

describe('loginSchema', () => {
  it('has only the login fields and no groups', () => {
    const s = loginSchema(http.config_schema, ['auth_token'])
    expect(Object.keys(s.properties!)).toEqual(['auth_token'])
    expect(s['x-groups']).toBeUndefined()
  })
  it("does not offer the main account's default login to a second user", () => {
    expect(loginSchema(bank.config_schema, ['username']).properties!.username.default).toBe('alex')
    expect(loginSchema(bank.config_schema, ['username'], true).properties!.username.default).toBe('')
  })
})

describe('usersOf', () => {
  it('lists both users of a surface, the main account first', () => {
    expect(usersOf([surface('bank', { username: 'alex', password: '********' }, ['Sam Okafor', { username: 'sam' }])], all)).toEqual([
      { name: 'alex', login: '', role: 'main' },
      { name: 'Sam Okafor', login: 'sam', role: 'second' },
    ])
  })
  it('names a second account nobody labeled by its login', () => {
    expect(usersOf([surface('bank', { username: 'alex' }, ['Second Account', { username: 'sam' }])], all).map((u) => u.name)).toEqual(['alex', 'sam'])
  })
  it('lists the users of every surface that chats, each once', () => {
    const users = usersOf(
      [surface('bank', { username: 'alex' }, ['Sam', { username: 'sam' }]), surface('bank', { username: 'jordan' }, ['Alex', { username: 'ALEX' }]), surface('bank', { username: 'crawler' }, null, 'website')],
      all,
    )
    expect(users.map((u) => u.name)).toEqual(['alex', 'jordan', 'Sam'])
  })
  it('counts a login without a name once, and none where nothing is set', () => {
    expect(usersOf([surface('http_chat', { auth_type: 'bearer', auth_token: '********' })], all)).toEqual([{ name: 'Main Account', login: '', role: 'main' }])
    expect(usersOf([surface('bank', { username: 'alex' }), surface('openai_chat', { api_key: '********' }, null, 'model_api')], all).map((u) => u.name)).toEqual(['alex'])
    expect(usersOf([surface('openai_chat', { api_key: '' }, null, 'model_api')], all)).toEqual([])
    expect(usersOf([surface('bank', { username: '', password: '********' })], all)).toEqual([])
  })
  it('still names the second account when the connector is not installed', () => {
    expect(usersOf([surface('gone', {}, ['Sam', { username: 'sam' }])], all)).toEqual([{ name: 'Sam', login: '', role: 'second' }])
  })
})
