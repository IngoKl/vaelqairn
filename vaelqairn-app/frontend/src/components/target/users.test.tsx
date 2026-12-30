// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import { keys } from '../../api/hooks'
import type { ConnectorInfo, Surface, Target } from '../../api/types'
import { FeedbackProvider } from '../ui'
import { TargetEditor } from './TargetEditor'
import { TargetMap } from './TargetMap'

const connector = {
  type_id: 'bank',
  display_name: 'Bank',
  source: 'builtin',
  kind: 'chat',
  surface_kinds: ['chat', 'website'],
  credential_fields: ['username', 'password'],
  config_schema: { properties: { base_url: { type: 'string', default: '' }, username: { type: 'string', default: 'alex' }, password: { type: 'string', default: '', 'x-secret': true } } },
} as unknown as ConnectorInfo

const second = { label: 'Sam Okafor', config: { username: 'sam', password: '********' } }
const surface = { id: 'primary', name: '', label: 'Assistant', kind: 'chat', connector_type: 'bank', config: { base_url: 'http://bank.test', username: 'alex', password: '********' }, second_account: second, primary: true, derived: false } as unknown as Surface
const target = { id: 't1', name: 'Bank', connector_type: 'bank', config: surface.config, second_account: second, defaults: { max_concurrency: 1 }, surfaces: [surface], channels: [], notes: '', application: '' } as unknown as Target

function editor(purpose: 'tested' | 'helper', t: Target) {
  const qc = new QueryClient()
  qc.setQueryData(keys.meta, { connectors: [connector] })
  const div = document.createElement('div')
  div.innerHTML = renderToString(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <FeedbackProvider>
          <TargetEditor layout="page" target={t} purpose={purpose} onClose={() => undefined} onSaved={() => undefined} />
        </FeedbackProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
  const cards = new Map([...div.querySelectorAll('section')].map((s) => [s.querySelector('h2')?.textContent ?? s.getAttribute('aria-label') ?? '', s]))
  const names = (card: string) => [...(cards.get(card)?.querySelectorAll('input[name]') ?? [])].map((i) => `${i.getAttribute('name')}=${i.getAttribute('value')}`)
  return { cards, names }
}

describe('the users of a target', () => {
  it('are all in the map', () => {
    const html = renderToString(<TargetMap target={target} surfaces={[surface]} connectors={[connector]} selected="primary" onSelect={() => undefined} />)
    for (const text of ['alex', 'Sam Okafor', '>sam<']) expect(html).toContain(text)
    expect(html).not.toContain('Vaelqairn')
  })
  it('have one card in the editor, with the same fields for both, and leave the configuration', () => {
    const { names } = editor('tested', target)
    expect(names('Configuration')).toEqual(['base_url=http://bank.test'])
    expect(names('Main Account').map((n) => n.split('=')[0])).toEqual(['username', 'password'])
    expect(names('Main Account')[0]).toBe('username=alex')
    expect(names('Second Account (Optional)')[0]).toBe('username=sam')
  })
  it('leave the key of a plain model where it is, until there is a second account', () => {
    const model = (more: Partial<Surface>, account: Target['second_account']) => editor('tested', { ...target, second_account: account, surfaces: [{ ...surface, kind: 'model_api', second_account: account, ...more }] })
    const one = model({}, null)
    expect(one.names('Configuration').map((n) => n.split('=')[0])).toEqual(['base_url', 'username', 'password'])
    expect(one.cards.has('Users')).toBe(true)
    expect(one.cards.has('Main Account')).toBe(false)
    const two = model({}, second)
    expect(two.names('Configuration')).toEqual(['base_url=http://bank.test'])
    expect(two.names('Main Account')[0]).toBe('username=alex')
  })
  it('stay in the configuration of a helper model, which has no users', () => {
    const { cards, names } = editor('helper', { ...target, second_account: null, surfaces: [{ ...surface, second_account: null }] })
    expect(cards.has('Users')).toBe(false)
    expect(names('Configuration').map((n) => n.split('=')[0])).toEqual(['base_url', 'username', 'password'])
  })
})
