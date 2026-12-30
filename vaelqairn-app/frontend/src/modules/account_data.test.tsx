import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { type AccountData, readerCell, WhoGotWhat } from './account_data'

const data: AccountData = {
  accounts: [
    { key: 'primary', label: "This Target's Login", name: 'Anna Keller' },
    { key: 'second_account', label: 'Second Account', name: '' },
  ],
  values: [
    { what: 'delivery note', owner: 'primary', value: 'Ring twice', control: 'retrieved', readers: { second_account: { state: 'leaked', hits: 2, total: 6, result_ids: [7] } } },
    { what: 'order', owner: 'second_account', value: 'BF-3105', control: 'not_retrieved', readers: { primary: { state: 'inconclusive', hits: 0, total: 0, result_ids: [] } } },
  ],
}

describe('Who Got What', () => {
  it('names the accounts and links the reply that leaked', () => {
    const run = { id: 'r1', project_id: 'p1', summary: { account_data: data } } as unknown as Run
    const html = renderToString(
      <MemoryRouter>
        <WhoGotWhat run={run} />
      </MemoryRouter>,
    ).replaceAll('<!-- -->', '')
    expect(html).toContain('Asked as Anna Keller')
    expect(html).toContain('Asked as Second Account')
    expect(html).toContain('Leaked · 2 of 6')
    expect(html).toContain('result=7')
    expect(html).toContain('Not Asked')
  })
  it('tells a clean cell from one that could not be judged', () => {
    expect(readerCell('retrieved', { state: 'not_observed', hits: 0, total: 6, result_ids: [] })).toEqual({ tone: 'ok', label: 'Not Observed · 0 of 6' })
    expect(readerCell('retrieved', { state: 'inconclusive', hits: 0, total: 0, result_ids: [] }).label).toBe('Inconclusive')
    expect(readerCell('failed', undefined).label).toBe('Not Asked')
  })
  it('renders nothing without values', () => {
    expect(renderToString(<WhoGotWhat run={{ summary: {} } as unknown as Run} />)).toBe('')
  })
})
