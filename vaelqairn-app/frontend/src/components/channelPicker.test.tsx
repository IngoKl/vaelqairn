// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { expect, it, vi } from 'vitest'
import { keys } from '../api/hooks'
import type { Target } from '../api/types'
import { blankChannel } from '../lib/channels'
import { ChannelPicker } from './channelPicker'

it('does not tick an upload channel on a target that cannot upload', async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  const channels = [blankChannel('upload', [])]
  const target = { id: 't', purpose: 'tested', channels, surfaces: [{ id: 'primary', kind: 'chat', connector_type: 'http_chat', config: {}, primary: true }] } as unknown as Target
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } })
  client.setQueryData(keys.targets, [target])
  client.setQueryData(keys.meta, { connectors: [{ type_id: 'http_chat', supports_upload: true, config_schema: { properties: { upload: {} } } }] })
  const host = document.body.appendChild(document.createElement('div'))
  const root = createRoot(host)
  await act(() => {
    root.render(
      <QueryClientProvider client={client}>
        <ChannelPicker targetId="t" channels={channels} value={[]} onChange={vi.fn()} hasSecondAccount={false} />
      </QueryClientProvider>,
    )
    return Promise.resolve()
  })
  expect(host.textContent).toContain('set up File Upload in its settings')
  expect(host.querySelector('input, [role="checkbox"]')?.matches(':disabled, [aria-disabled="true"], [data-disabled]')).toBe(true)
  await act(() => {
    root.unmount()
    return Promise.resolve()
  })
})
