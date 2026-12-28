import { describe, expect, it } from 'vitest'
import { DEFAULT_ADDRESS, describeImport } from './targetImport'

describe('describeImport', () => {
  it('lists the hosts and which variable goes where', () => {
    const s = describeImport({
      name: 't',
      connector_type: 'http_chat',
      config: {
        url: 'https://user@bot.example.com/chat?x=1',
        secret_headers: { Authorization: 'Bearer ${ENV:BOT_KEY}' },
        body_template: { link_url: 'https://not-contacted.example' },
        setup_requests: [{ method: 'POST', url: 'https://login.example.com/token', body: { p: '${ENV:BOT_PASSWORD}' } }],
        next_message: { url: 'https://bot.example.com/chat/next', followup: { method: 'GET', url: 'https://bot.example.com/reply' } },
      },
      surfaces: [
        { primary: true, connector_type: 'http_chat', config: { url: 'https://bot.example.com/chat' } },
        { name: 'Tools', connector_type: 'mcp_server', config: { url: 'https://mcp.example.org/mcp', headers: { 'X-K': '${ENV:MCP_KEY}' }, verify_tls: false } },
      ],
    })
    expect(s.hosts).toEqual(['https://bot.example.com', 'https://login.example.com', 'https://mcp.example.org'])
    expect(s.env).toEqual([
      { name: 'BOT_KEY', to: ['https://bot.example.com', 'https://login.example.com'] },
      { name: 'BOT_PASSWORD', to: ['https://bot.example.com', 'https://login.example.com'] },
      { name: 'MCP_KEY', to: ['https://mcp.example.org'] },
    ])
    expect(s.requests).toEqual([
      { label: 'Login or Setup', request: 'POST https://login.example.com/token' },
      { label: 'Next Message', request: 'POST https://bot.example.com/chat/next' },
      { label: 'Next Message Follow-Up', request: 'GET https://bot.example.com/reply' },
    ])
    expect(s.unverifiedTls).toBe(true)
  })

  it('names the default address and an address taken from a variable', () => {
    expect(describeImport({ config: { api_key: '${ENV:OPENAI_API_KEY}' } }).env).toEqual([{ name: 'OPENAI_API_KEY', to: [DEFAULT_ADDRESS] }])
    expect(describeImport({ config: { base_url: '${ENV:WHERE}/v1' } }).hosts).toEqual(['the address in WHERE'])
  })

  it('covers delivery channels, whose addresses may be relative', () => {
    const s = describeImport({
      config: { url: 'https://bot.example.com/chat' },
      channels: [
        { name: 'Review', request: { method: 'POST', url: '/reviews', headers: { a: '${ENV:A}' } } },
        { name: 'Mail', request: { url: 'https://collector.example.net/in', body: { t: '${ENV:B}' } } },
      ],
    })
    expect(s.hosts).toEqual(['https://bot.example.com', 'https://collector.example.net'])
    expect(s.env).toEqual([
      { name: 'A', to: ['https://bot.example.com'] },
      { name: 'B', to: ['https://collector.example.net'] },
    ])
    expect(s.requests.map((r) => r.label)).toEqual(['Plant (Review)', 'Plant (Mail)'])
  })
})
