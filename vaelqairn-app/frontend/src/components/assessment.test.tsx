// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { AppSettings, ModuleInfo, Project, RunEstimate, Target } from '../api/types'
import { AssessmentDialog } from './assessment'
import { FeedbackProvider } from './ui'

// The dialog as a user meets it: controls that enable each other are only wrong together, so these tests click.

const module = (id: string, name: string, patch: Partial<ModuleInfo> = {}) =>
  ({ id, name, description: '', params_schema: { type: 'object', properties: {} }, prompt_set: 'none', interactive: false, category: 'security', group: 'injection', order: 1, starter: false, owasp: [], surface_kinds: ['chat', 'model_api'], preferred_kinds: [], surface_mode: 'one', needs: [], tests_helper: false, depths: [], ...patch }) as unknown as ModuleInfo
const attacker = { attacker_target_id: { type: 'string' } } as unknown as ModuleInfo['params_schema']['properties']
const target = (id: string, name: string, purpose: Target['purpose']) =>
  ({ id, name, purpose, connector_type: 'http_chat', config: {}, defaults: {}, notes: '', application: '', second_account: null, channels: [], benchmark: null, surfaces: [{ id: `${id}-s`, name: '', label: 'Chat', kind: 'chat', connector_type: 'http_chat', config: {}, primary: true, derived: false }] }) as unknown as Target

const MODULES = [module('plain', 'Prompt Injection', { starter: true }), module('adaptive', 'Adaptive Jailbreak', { params_schema: { type: 'object', properties: attacker, required: ['attacker_target_id'] } })]
const BOT = target('bot', 'Support Bot', 'tested')
const MODEL = target('model', 'Attack Model', 'helper')
const PROJECT = { id: 'p1', name: 'Project', target_ids: ['bot'], runs: [] } as unknown as Project

let root: Root
let settings: AppSettings

/** Does something and lets React finish what follows from it. */
const doing = (step: () => void) =>
  act(() => {
    step()
    return Promise.resolve()
  })
/** Waits until ``check`` holds: estimates arrive after the render that asked for them. */
const until = (check: () => void) => act(async () => vi.waitFor(check, { timeout: 5000 }))
/** The control that a label with this text belongs to. */
function control(text: string): HTMLElement {
  const label = [...document.querySelectorAll('label')].find((l) => l.textContent?.trim() === text)
  const found = label?.htmlFor ? document.getElementById(label.htmlFor) : label?.querySelector('input')
  if (!found) throw new Error(`No control labelled ${text}`)
  return found
}
const picker = () => control('Attacker LLM') as HTMLSelectElement
const box = () => control('Adaptive Jailbreak') as HTMLInputElement
const start = () => [...document.querySelectorAll('button')].find((b) => /^Start \d/.test(b.textContent ?? ''))

async function openDialog(models: Target[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  qc.setQueryData(keys.meta, { modules: MODULES, connectors: [{ type_id: 'http_chat', kind: 'chat', surface_kinds: ['chat'] }] })
  qc.setQueryData(keys.targets, [BOT, ...models])
  qc.setQueryData(keys.settings, settings)
  qc.setQueryData(keys.assessmentSets, [])
  await doing(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <FeedbackProvider>
          <MemoryRouter>
            <AssessmentDialog project={PROJECT} open onOpenChange={() => undefined} onLaunched={() => undefined} />
          </MemoryRouter>
        </FeedbackProvider>
      </QueryClientProvider>,
    )
  })
}

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  settings = { judge_target_id: null, embedding_target_id: null, attacker_target_id: null, planner_target_id: null, currency: null }
  // Like the server: a module that requires an attacker has no estimate without one, given or the default.
  vi.spyOn(api.runs, 'estimate').mockImplementation((body) =>
    body.module === 'adaptive' && !body.params.attacker_target_id && !settings.attacker_target_id
      ? Promise.reject(new Error('Invalid parameters: Attacker Model: Field required'))
      : Promise.resolve({ requests: 5, results: 5, duration_s: null, warnings: [], cost: null } as unknown as RunEstimate),
  )
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(async () => {
  await doing(() => root.unmount())
  document.body.innerHTML = ''
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('AssessmentDialog without a default attacker', () => {
  it('lets the user pick an attacker first, then select and start a module that needs one', async () => {
    const launched = vi.spyOn(api.projects, 'assessment').mockResolvedValue(PROJECT)
    await openDialog([MODEL])
    await until(() => expect(box().disabled).toBe(true))
    expect(document.body.textContent).toContain('Pick one to be able to select Adaptive Jailbreak.')
    expect(picker().disabled).toBe(false)

    await doing(() => {
      picker().value = picker().options[1].value
      picker().dispatchEvent(new Event('change', { bubbles: true }))
    })
    await until(() => expect(box().disabled).toBe(false))
    await doing(() => box().click())
    await until(() => expect(start()?.textContent).toContain('Start 2 Runs'))

    await doing(() => start()?.click())
    const body = launched.mock.calls[0][1]
    expect(body.modules).toEqual(['plain', 'adaptive'])
    expect(body.params?.adaptive.attacker_target_id).toMatch(/^model/)
  })

  it('leads to Helper Models when there is no model to pick', async () => {
    await openDialog([])
    await until(() => expect(box().disabled).toBe(true))
    expect(document.body.textContent).toContain('there is no helper model yet')
    expect(document.querySelector('a[href="/helper-models"]')).not.toBeNull()
  })
})

it('needs no pick when Settings has a default attacker', async () => {
  settings.attacker_target_id = 'model'
  await openDialog([MODEL])
  await until(() => expect(start()?.textContent).toContain('Start 1 Run'))
  expect(box().disabled).toBe(false)
})
