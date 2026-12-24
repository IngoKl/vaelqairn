import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import type { JSONSchema } from '../api/types'
import { FeedbackProvider } from './ui'
import { SchemaForm } from './SchemaForm'

function html(schema: JSONSchema, value: Record<string, unknown> = {}, flagMissing = false): string {
  const qc = new QueryClient()
  return renderToString(
    <QueryClientProvider client={qc}>
      <FeedbackProvider>
        <MemoryRouter>
          <SchemaForm schema={schema} value={value} onChange={vi.fn()} flagMissing={flagMissing} />
        </MemoryRouter>
      </FeedbackProvider>
    </QueryClientProvider>,
  )
}

describe('SchemaForm', () => {
  // One property per shape Pydantic emits for the connector configs and module params.
  const schema: JSONSchema = {
    type: 'object',
    $defs: { Setup: { type: 'object', title: 'Setup', properties: { url: { type: 'string', title: 'URL' }, body: { title: 'Body' } } } },
    required: ['attacker_target_id'],
    properties: {
      method: { enum: ['GET', 'POST'], type: 'string', default: 'POST', title: 'Method' },
      repetitions: { type: 'integer', minimum: 1, maximum: 50, default: 3, title: 'Repetitions' },
      idle_timeout_s: { type: 'number', exclusiveMinimum: 0, default: 2, title: 'Idle Timeout (s)' },
      seed: { anyOf: [{ type: 'integer' }, { type: 'null' }], default: null, title: 'Seed' },
      stream: { type: 'boolean', default: true, title: 'Stream', description: 'Ask for a streamed reply' },
      api_key: { type: 'string', default: '', title: 'API Key', 'x-secret': true },
      system_prompt: { type: 'string', default: '', title: 'System Prompt', 'x-widget': 'textarea' },
      headers: { type: 'object', additionalProperties: { type: 'string' }, default: { Accept: 'text/plain' }, title: 'Headers', 'x-widget': 'keyvalue' },
      body_template: { default: { message: '{{message}}' }, title: 'Body Template', 'x-widget': 'json' },
      tool_choice: { anyOf: [{ type: 'string' }, { type: 'object', additionalProperties: true }, { type: 'null' }], default: null, title: 'Tool Choice' },
      known_fragments: { type: 'array', items: { type: 'string' }, default: ['You are Ava, the assistant'], title: 'Known Fragments', 'x-canaries': ['system_prompt'] },
      relogin_on: { type: 'array', items: { type: 'integer' }, default: [401, 403], title: 'Relogin On' },
      augmentations: { type: 'array', items: { enum: ['capitalize', 'noise'], type: 'string' }, default: ['noise'], title: 'Augmentations', 'x-enum-labels': { capitalize: 'Random Capitalisation', noise: 'Character Noise' } },
      setup_requests: { type: 'array', items: { $ref: '#/$defs/Setup' }, default: [{ url: 'https://example.test/login' }], title: 'Setup Requests' },
      session_init: { anyOf: [{ $ref: '#/$defs/Setup' }, { type: 'null' }], default: null, title: 'Session Init' },
      delivery: { $ref: '#/$defs/Setup', default: { url: '' }, title: 'Delivery' },
      strategy_items: { type: 'array', items: {}, default: [], title: 'Strategy Items', 'x-hidden': true },
      custom_text: { type: 'string', default: '', title: 'Custom Text', 'x-show-if': { method: ['GET'] } },
      early_stop: { type: 'boolean', default: true, title: 'Early Stop', 'x-advanced': true },
      call_tools: { type: 'boolean', default: false, title: 'Call Tools', 'x-danger': true },
      beacon_url: { type: 'string', default: '', title: 'Beacon URL', 'x-beacon': 'url' },
      attacker_target_id: { type: 'string', title: 'Attacker Target', 'x-widget': 'target' },
      judge_target_id: { anyOf: [{ type: 'string' }, { type: 'null' }], default: null, title: 'Judge Target', 'x-widget': 'target' },
      model: { type: 'string', default: '', title: 'Model', 'x-widget': 'model' },
      strategy_set_id: { type: 'string', default: '', title: 'Strategy Set', 'x-widget': 'prompt-set' },
      bypasses: { type: 'array', items: { type: 'string' }, default: [], title: 'Bypasses', 'x-widget': 'bypasses' },
    },
  }

  it('renders every schema shape the backend emits', () => {
    const out = html(schema)
    for (const label of ['Method', 'Repetitions', 'Idle Timeout (s)', 'Seed', 'Stream', 'API Key', 'System Prompt', 'Headers', 'Body Template', 'Tool Choice', 'Known Fragments', 'Relogin On', 'Augmentations', 'Setup Requests', 'Session Init', 'Delivery', 'Call Tools', 'Beacon URL', 'Attacker Target', 'Judge Target', 'Model', 'Strategy Set', 'Bypasses']) {
      expect(out, label).toContain(`>${label}<`)
    }
    // defaults show in their widgets
    expect(out).toMatch(/<option value="POST" selected="">POST<\/option>/)
    expect(out).toContain('value="3"')
    expect(out).toContain('Allowed: 1–50')
    expect(out).toContain('You are Ava, the assistant')
    expect(out).toContain('value="401, 403"')
    expect(out).toContain('value="https://example.test/login"')
    expect(out).toContain('{{message}}')
    // the secret is a password field, never a text field
    expect(out).toMatch(/<input[^>]*type="password"/)
  })

  it('ties every label to its control and gives every field an id or a name', () => {
    const out = html(schema)
    // A label either points at an element by id or wraps its input (the checkboxes).
    for (const m of out.matchAll(/<label([^>]*)>(.{0,20})/g)) {
      const target = /\bfor="([^"]+)"/.exec(m[1])?.[1]
      if (target) expect(out, `label for ${target}`).toContain(`id="${target}"`)
      else expect(m[2], 'a label without for wraps its input').toMatch(/^<input/)
    }
    // Checkboxes are ui.tsx's: the label wraps them.
    const unnamed = [...out.matchAll(/<(input|select|textarea)\b[^>]*>/g)].map((m) => m[0]).filter((tag) => !/\b(id|name)="/.test(tag) && !tag.includes('type="checkbox"'))
    expect(unnamed).toEqual([])
  })

  it('leaves out hidden fields, fields whose condition is off and the collapsed advanced section', () => {
    const out = html(schema)
    expect(out).not.toContain('Strategy Items')
    expect(out).not.toContain('Custom Text')
    expect(out).not.toContain('Early Stop')
    expect(out).toContain('Advanced Settings')
    expect(out).toContain('These settings make the run send requests with side effects on the target.')
  })

  it('labels a list of choices with the labels declared on the list field', () => {
    const out = html(schema)
    expect(out).toContain('Random Capitalisation')
    expect(out).toContain('Character Noise')
    expect(out).not.toContain('>Capitalize<')
  })
})

describe('SchemaForm select fields', () => {
  const effort = {
    anyOf: [{ enum: ['low', 'high'], type: 'string' }, { type: 'null' }],
    default: null,
    title: 'Reasoning Effort',
  }
  it('label an optional select’s empty option with x-empty-label', () => {
    const out = html({ type: 'object', properties: { reasoning_effort: { ...effort, 'x-empty-label': '— Model Default —' } } })
    expect(out).toContain('— Model Default —')
  })
  it('fall back to a dash without one', () => {
    const out = html({ type: 'object', properties: { reasoning_effort: effort } })
    expect(out).not.toContain('Model Default')
    expect(out).toContain('>—</option>')
  })
})

describe('SchemaForm Advanced Settings', () => {
  const schema: JSONSchema = {
    type: 'object',
    required: ['secret_word'],
    properties: {
      trials: { type: 'integer', default: 3, title: 'Trials' },
      secret_word: { type: 'string', title: 'Secret Word', 'x-advanced': true },
    },
  }
  it('stays collapsed while nothing in it is missing', () => {
    expect(html(schema)).not.toContain('Secret Word')
    expect(html(schema, { secret_word: 'x' }, true)).not.toContain('Secret Word')
  })
  it('opens by itself when a required field inside it is missing, so it can be found and focused', () => {
    const out = html(schema, {}, true)
    expect(out).toContain('Secret Word')
    expect(out).toContain('data-missing-field="secret_word"')
  })
})

describe('SchemaForm JSON fields', () => {
  it('shows an unset (null) JSON value as an empty field, not the text "null"', () => {
    // history_item: Any, saved as null by the cURL import; its help says "Empty = …".
    const schema: JSONSchema = { type: 'object', properties: { history_item: { title: 'History Item' } } }
    const out = html(schema, { history_item: null })
    expect(out).toMatch(/<textarea[^>]*aria-label="History Item"[^>]*><\/textarea>/)
    expect(html(schema, { history_item: { role: 'x' } })).toContain('&quot;role&quot;')
  })
})
