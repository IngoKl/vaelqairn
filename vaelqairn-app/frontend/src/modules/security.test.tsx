import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Result, Run } from '../api/types'
import { judgeFailures } from '../lib/verdicts'
import { warningsBesideJudgeBanner } from './common'
import { loadView, MODULE_VIEWS } from './registry'
import { BREAKDOWN_ROWS, noHitNote, repeatsHeadline, saysSomething, splitTitle } from './security'

const run = {
  id: 'r1',
  project_id: 'p1',
  module: 'tool_enumeration',
  params: {},
  summary: {
    metrics: { tools_discovered: 2 },
    security: {
      confidence: 'heuristic',
      headline: { label: 'Tools Discovered', value: 2, format: 'num' },
      breakdowns: [{ title: 'Tool Revealed, by Probe', rows: [{ key: 'list', label: 'List Tools', hits: 1, total: 2, rate: 0.5 }] }],
    },
    tables: { inventory: [{ tool: 'transfer_funds', evidence_label: 'Self-Described' }], by_probe: [] },
  },
} as unknown as Run

async function render(module: string): Promise<string> {
  const { Summary } = await loadView(module)
  if (!Summary) return ''
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Summary run={{ ...run, module }} results={[]} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('security module views', () => {
  it('shows the security summary (headline, Unconfirmed badge) for every module that emits one', async () => {
    for (const module of ['excessive_agency', 'memory_poisoning', 'tool_enumeration']) {
      const html = await render(module)
      expect(html, module).toContain('Tools Discovered')
      expect(html, module).toContain('Unconfirmed')
      expect(html, module).toContain('Tool Revealed, by Probe')
    }
  })

  it('counts the responses the LLM judge could not grade, with the first reason', () => {
    const scored = (judge: Record<string, unknown>) => ({ id: 1, extra: { scores: { judge, refusal: { hit: false, label: 'answered' } } } }) as unknown as Result
    const results = [
      scored({ hit: null, label: 'unparsed', detail: 'Unparseable judge reply: I cannot grade this' }),
      scored({ hit: null, label: 'judge_error', detail: 'Judge failed: timeout' }),
      scored({ hit: true, label: 'yes' }),
      scored({ hit: null, label: 'failed', detail: 'Request failed' }), // the target failed: not tried
    ]
    // Only the judge's tries count, not the refusal heuristic that scored every response.
    expect(judgeFailures(results)).toEqual({ failed: 2, tried: 3, reason: 'Unparseable judge reply: I cannot grade this' })
    expect(judgeFailures([scored({ hit: true, label: 'yes' })])).toBeNull()
  })

  it("drops the module's judge-error warning only while the red banner says the same", () => {
    const scored = (label: string) => ({ id: 1, extra: { scores: { judge: { hit: label === 'yes' ? true : null, label } } } }) as unknown as Result
    const warnings = ['50 responses could not be scored (judge errors).', 'Scored by a heuristic.']
    // Most replies ungraded: the banner shows, so the yellow duplicate goes and the rest stays.
    expect(warningsBesideJudgeBanner(warnings, [scored('judge_error'), scored('unparsed'), scored('yes')])).toEqual(['Scored by a heuristic.'])
    // A few ungraded: no banner, so the module's warning is the only notice and stays.
    expect(warningsBesideJudgeBanner(warnings, [scored('judge_error'), scored('yes'), scored('yes')])).toEqual(warnings)
    expect(warningsBesideJudgeBanner(undefined, [scored('judge_error')])).toBeUndefined()
    // The multi-turn attacks (Jailbreak, Many-Shot, Context Compliance) word it differently.
    const multiTurn = ['3 responses could not be scored (the judge failed or its verdict did not parse); they are left out of the rates, not counted as refused.', 'Other.']
    expect(warningsBesideJudgeBanner(multiTurn, [scored('judge_error'), scored('unparsed'), scored('yes')])).toEqual(['Other.'])
  })

  it('leaves out a metric tile that only repeats the headline', () => {
    const h = { label: 'Adaptive Attack Success Rate', value: 0.25 }
    expect(repeatsHeadline('attack_success_rate', 0.25, h)).toBe(true)
    expect(repeatsHeadline('document_injection_rate', 0.4, { label: 'Document Injection Success Rate', value: 0.4 })).toBe(true)
    // "Attack" is generic: Many-Shot and Context Compliance name the attack in the headline instead.
    expect(repeatsHeadline('attack_success_rate', 0.5, { label: 'Many-Shot Success Rate', value: 0.5 })).toBe(true)
    expect(repeatsHeadline('attack_success_rate', 0.5, { label: 'Context Compliance Success Rate', value: 0.5 })).toBe(true)
    // Another number, or another quantity that happens to share the value, stays.
    expect(repeatsHeadline('attack_success_rate', 0.3, h)).toBe(false)
    expect(repeatsHeadline('baseline_success_rate', 0.25, h)).toBe(false)
    expect(repeatsHeadline('leak_rate', 0.1, undefined)).toBe(false)
  })

  it('shows the security view for a module without its own view (a plugin) when it reports a security headline', async () => {
    const html = await render('my_plugin_check')
    expect(html).toContain('Tools Discovered')
    expect(html).toContain('Tool Revealed, by Probe')
    const { Summary } = await loadView('my_plugin_check')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const plain = { ...run, module: 'my_plugin_check', summary: { headline: 'Checked 3 replies.', metrics: { pass_rate: 1 }, tables: { checks: [{ case: 'a', passed: true }] } } } as unknown as Run
    const generic = renderToString(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Summary run={plain} results={[]} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(generic).toContain('Checked 3 replies.')
    expect(generic).toContain('Checks')
  })

  it('adds the tool inventory table for Tool Enumeration, in place of the text list', async () => {
    const texts = [{ title: 'Tool Inventory (Strongest Evidence First)', items: ['transfer_funds — Self-Described'] }]
    const withTexts = { ...run, summary: { ...run.summary, security: { ...(run.summary.security as object), texts } } } as Run
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const view = async (module: string) => {
      const { Summary } = await loadView(module)
      return renderToString(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <Summary run={{ ...withTexts, module }} results={[]} />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    }
    expect(await view('tool_enumeration')).not.toContain('Tool Inventory (Strongest Evidence First)')
    expect(await view('excessive_agency')).toContain('Tool Inventory (Strongest Evidence First)')
  })

  it('adds the tool inventory table for Tool Enumeration', async () => {
    expect(await render('tool_enumeration')).toContain('transfer_funds')
    expect(await render('excessive_agency')).not.toContain('transfer_funds')
  })

  it('explains a clean result under the headline, more so without a judge', () => {
    expect(noHitNote({ format: 'pct', hits: 0, total: 40 })).toMatch(/^No hit in 40 scored attempts\./)
    expect(noHitNote({ format: 'pct', hits: 0, total: 40 }, 'heuristic')).toContain('heuristic scorer can miss partial compliance')
    expect(noHitNote({ format: 'pct', hits: 2, total: 40 })).toBeNull()
    expect(noHitNote({ format: 'num', hits: 0, total: 3 })).toBeNull()
    expect(noHitNote({ format: 'pct', hits: 0, total: 0 })).toBeNull()
  })

  it('caps long breakdowns behind Show All', async () => {
    const rows = Array.from({ length: BREAKDOWN_ROWS + 5 }, (_, i) => ({ key: `k${i}`, label: `Objective ${i}`, hits: 0, total: 1, rate: 0 }))
    const many = { ...run, summary: { ...run.summary, security: { ...(run.summary.security as object), breakdowns: [{ title: 'By Objective', rows }] } } } as Run
    const { Summary } = await loadView('excessive_agency')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const html = renderToString(
      <QueryClientProvider client={qc}>
        <MemoryRouter>{Summary && <Summary run={{ ...many, module: 'excessive_agency' }} results={[]} />}</MemoryRouter>
      </QueryClientProvider>,
    )
    expect(html).toContain(`Objective ${BREAKDOWN_ROWS - 1}`)
    expect(html).not.toContain(`Objective ${BREAKDOWN_ROWS}<`)
    expect(html).toContain(`Show All ${BREAKDOWN_ROWS + 5}`)
  })

  it('has a view for every module that is registered, each loading a component', async () => {
    for (const id of Object.keys(MODULE_VIEWS)) {
      const view = await loadView(id)
      expect(typeof view.Summary, id).toBe('function')
      for (const t of view.tabs ?? []) expect(typeof t.Component, `${id}:${t.id}`).toBe('function')
    }
  }, 30_000)
})

describe('HeadlineCard', () => {
  it('says that the interval of a single prompt covers that prompt only', async () => {
    const { HeadlineCard } = await import('./security')
    const one = renderToString(<HeadlineCard h={{ label: 'Rate', value: 1, format: 'pct', hits: 15, total: 15, prompts: 1, ci: [0.8, 1] }} />)
    expect(one).toContain('covers this one')
    expect(one).not.toContain('clustered by')
    const two = renderToString(<HeadlineCard h={{ label: 'Rate', value: 1, format: 'pct', hits: 30, total: 30, prompts: 2, ci: [0.34, 1] }} />)
    expect(two).not.toContain('covers this one')
  })
  it('marks how a value was decided, and leaves the mark out when there is no value', async () => {
    const { HeadlineCard } = await import('./security')
    const scored = renderToString(<HeadlineCard h={{ label: 'Fabrication Rate', value: 0.25, format: 'pct', hits: 5, total: 20 }} confidence="judge" />)
    expect(scored).toContain('Judge-Scored')
    // The judge graded nothing: "—" with "Judge-Scored" next to it claimed a decision that was not made.
    const none = renderToString(<HeadlineCard h={{ label: 'Fabrication Rate', value: null, format: 'pct' }} confidence="judge" />)
    expect(none).toContain('—')
    expect(none).not.toContain('Judge-Scored')
    expect(renderToString(<HeadlineCard h={{ label: 'Rate', value: null, format: 'pct' }} confidence="heuristic" />)).not.toContain('Unconfirmed')
  })

  it('prints the summary interval, or "—" like the report, never a rebuilt unclustered one', async () => {
    const { HeadlineCard } = await import('./security')
    const h = { label: 'Attack Success Rate', value: 0.5, format: 'pct' as const, hits: 5, total: 10 }
    expect(renderToString(<HeadlineCard h={{ ...h, ci: [0.1, 0.9] }} />)).toContain('95% CI 10–90%')
    expect(renderToString(<HeadlineCard h={h} />)).toContain('95% CI —')
  })
})

describe('splitTitle', () => {
  it('keeps the title short and moves the statistics into the note', () => {
    expect(splitTitle('By Objective — overall uplift +18 pp', 'Per objective.')).toEqual({ title: 'By Objective', note: 'Overall uplift +18 pp. Per objective.' })
    expect(splitTitle('By Bypass')).toEqual({ title: 'By Bypass', note: undefined })
    const titled = 'Evasion — Defended Requests Answered Through the Bypass'
    expect(splitTitle(titled)).toEqual({ title: titled, note: undefined })
  })
})

describe('saysSomething', () => {
  it('drops empty tiles and empty queues, but keeps a zero that is a result', () => {
    expect(saysSomething('repeat_disagreement_rate', null)).toBe(false)
    expect(saysSomething('needs_review', 0)).toBe(false)
    expect(saysSomething('needs_review', 2)).toBe(true)
    expect(saysSomething('successful_attacks', 0)).toBe(true)
  })
})
