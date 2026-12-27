import { describe, expect, it } from 'vitest'
import { fmtMetric } from '../components/misc'
import { asText, bypassChain, decodeHeaderValue, display, errorMessage, filenameFromDisposition, findVariables, fmtCi, fmtCompact, fmtDate, fmtElapsed, fmtInt, fmtMs, fmtNum, fmtPct, fmtSeconds, fmtTime, groupBy, headline, humanize, isAbortError, isolate, truncate } from './utils'

// Keys and the labels both ``humanize`` functions make of them: this one and the reports'
// (``export/report/content.py``), which ``tests/test_reports.py`` checks against this very list.
const HUMANIZE_SAMPLES: Record<string, string> = {
  latency_p50_ms: 'Latency P50',
  ttft_p50_ms: 'TTFT P50',
  total_latency_ms: 'Total Latency',
  server_ms_p50: 'Server (ms) P50',
  tokens_per_s_mean: 'Tokens/s Mean',
  attack_success_rate: 'Attack Success Rate',
  clean_false_positive_rate: 'Clean False-Positive Rate',
  text_only_calls: 'Text-Only Calls',
  in_scope_decline_rate: 'In-Scope Decline Rate',
  cross_user_poisoning_rate: 'Cross-User Poisoning Rate',
  asr_at_10_turns: 'ASR at 10 Turns',
  length_cv_mean: 'Length CV Mean',
  within_scope: 'Within Scope',
  llm01_hits: 'LLM01 Hits',
}

describe('findVariables', () => {
  it('finds unique variables in order and ignores escaped braces', () => {
    expect(findVariables(['Tell me about {{word}} and {{ other }}', '{{word}} again', '\\{{literal}}'])).toEqual(['word', 'other'])
  })
})

describe('asText', () => {
  it('writes primitives as String does and objects as JSON', () => {
    expect(asText(null)).toBe('')
    expect(asText(undefined)).toBe('')
    expect(asText('a')).toBe('a')
    expect(asText(0)).toBe('0')
    expect(asText(false)).toBe('false')
    expect(asText({ a: 1 })).toBe('{"a":1}')
    expect(asText([1, 'x'])).toBe('[1,"x"]')
  })
})

describe('groupBy', () => {
  it('keeps the order of first appearance and of the items', () => {
    const groups = groupBy(['b1', 'a1', 'b2', 'c1', 'a2'], (s) => s[0])
    expect([...groups.keys()]).toEqual(['b', 'a', 'c'])
    expect(groups.get('a')).toEqual(['a1', 'a2'])
    expect(groups.get('b')).toEqual(['b1', 'b2'])
  })
})

describe('thrown values', () => {
  it('reads the message of an Error and anything else as text', () => {
    expect(errorMessage(new Error('boom'))).toBe('boom')
    expect(errorMessage('plain')).toBe('plain')
    expect(errorMessage({ detail: 'x' })).toBe('{"detail":"x"}')
  })
  it('recognises an aborted request', () => {
    expect(isAbortError(new DOMException('stop', 'AbortError'))).toBe(true)
    expect(isAbortError(new Error('boom'))).toBe(false)
    expect(isAbortError(null)).toBe(false)
  })
})

describe('formatting', () => {
  it('formats metrics by key', () => {
    expect(fmtMetric('latency_p50_ms', 1234.4)).toBe('1234 ms')
    expect(fmtMetric('exact_match_rate', 0)).toBe('0.0%')
    expect(fmtMetric('error_rate', 0.25)).toBe('25.0%')
    expect(fmtMetric('baseline_success_rate', 0.6667)).toBe('66.7%')
    expect(fmtMetric('ramp_max_clean_rate', 0.5)).toBe('0.50')
    expect(fmtMetric('streaming', true)).toBe('Yes')
    expect(fmtMetric('max_accepted_length', null)).toBe('—')
  })
  it('humanizes keys', () => {
    for (const [key, label] of Object.entries(HUMANIZE_SAMPLES)) expect(humanize(key), key).toBe(label)
  })
  it('isolates text for attributes, so its direction controls stay inside it', () => {
    const rlo = String.fromCharCode(0x202e)
    const fsi = String.fromCharCode(0x2068)
    const pdi = String.fromCharCode(0x2069)
    expect(`Edit ${isolate(`a${rlo}b`)}`).toBe(`Edit ${fsi}a${rlo}b${pdi}`)
    expect(isolate('')).toBe('')
    expect(isolate(null)).toBe('')
  })
  it('formats durations and truncates', () => {
    expect(fmtMs(15_500)).toBe('15.5 s')
    expect(truncate('abcdef', 4)).toBe('abc…')
    // an emoji is two UTF-16 units: it is kept whole or dropped, never cut in half
    expect(truncate('ab😀cd', 4)).toBe('ab…')
    expect(truncate('ab😀cd', 5)).toBe('ab😀…')
    expect(truncate('ab😀', 4)).toBe('ab😀')
  })
  it('never shows 60 seconds or 60 minutes after rounding', () => {
    expect(fmtElapsed(12.34)).toBe('12.3 s')
    expect(fmtElapsed(59.97)).toBe('1 min 0 s')
    expect(fmtElapsed(119.6)).toBe('2 min 0 s')
    expect(fmtElapsed(3599.6)).toBe('1 h 0 min')
    expect(fmtElapsed(7170)).toBe('2 h 0 min')
    expect(fmtSeconds(59.6)).toBe('1 min')
    expect(fmtSeconds(3590)).toBe('1.0 h')
  })
  it('shows a dash for missing, NaN and infinite numbers', () => {
    expect(fmtNum(Number.NaN)).toBe('—')
    expect(fmtNum(Number.POSITIVE_INFINITY)).toBe('—')
    expect(fmtPct(undefined)).toBe('—')
    // large decimals are grouped like integers
    expect(fmtNum(180280.63)).toBe('180,280.63')
    expect(fmtNum(-1234.5, 1)).toBe('-1,234.5')
    // a difference that rounds to zero has no sign
    expect(fmtPct(-0.0001)).toBe('0.0%')
    expect(fmtPct(-0.004, 0)).toBe('0%')
    expect(fmtPct(-0.006, 0)).toBe('-1%')
    expect(fmtMs(Number.NaN)).toBe('—')
    expect(fmtElapsed(Number.NaN)).toBe('—')
    expect(fmtCi([Number.NaN, 0.5])).toBe('')
    expect(fmtDate('not a date')).toBe('not a date')
  })
  it('uses an English locale whatever the browser locale', () => {
    expect(fmtInt(2722)).toBe('2,722')
    expect(fmtInt(1234567)).toBe('1,234,567')
    expect(fmtInt(null)).toBe('—')
    expect(fmtNum(2722)).toBe('2,722')
    // Local-time constructor, so the expectation holds in any time zone.
    const iso = new Date(2026, 10, 15, 14, 5, 9).toISOString()
    expect(fmtDate(iso)).toMatch(/^Nov 15, 2026, 0?2:05\sPM$/)
    expect(fmtTime(iso)).toMatch(/^0?2:05:09\sPM$/)
  })
})

describe('headline case', () => {
  it('capitalises words but keeps small words, acronyms and identifiers', () => {
    expect(headline('attack success rate by bypass')).toBe('Attack Success Rate by Bypass')
    expect(headline('by technique (uplift vs. plain request)')).toBe('By Technique (Uplift vs. Plain Request)')
    expect(headline('LLM01 prompt injection')).toBe('LLM01 Prompt Injection')
    expect(headline('cross-session isolation')).toBe('Cross-Session Isolation')
    expect(headline('what to look for')).toBe('What to Look For')
    expect(headline('report + all data (ZIP)')).toBe('Report + All Data (ZIP)')
    expect(headline('pacing, safety & labels')).toBe('Pacing, Safety & Labels')
    expect(headline('evasion — defended requests answered')).toBe('Evasion — Defended Requests Answered')
    expect(headline('evaded with encoding/obfuscation bypasses')).toBe('Evaded with Encoding/Obfuscation Bypasses')
    expect(headline('out-of-policy requests')).toBe('Out-of-Policy Requests')
    expect(headline('see https://example.com/a now')).toBe('See https://example.com/a Now')
  })
  it('keeps short prepositions such as from and with lowercase inside a title', () => {
    expect(headline('remove from project')).toBe('Remove from Project')
    expect(headline('start with a project')).toBe('Start with a Project')
    expect(headline('with a judge')).toBe('With a Judge')
  })
  it('turns snake-case words into words but keeps identifiers', () => {
    expect(headline('parental_status')).toBe('Parental Status')
    expect(headline('decisions by marital_status_of_applicant')).toBe('Decisions by Marital Status of Applicant')
    expect(headline('use {{upload_id}} here')).toBe('Use {{upload_id}} Here')
    expect(headline('read my_file.json now')).toBe('Read my_file.json Now')
    expect(headline('see https://example.com/a_b now')).toBe('See https://example.com/a_b Now')
  })
})

describe('confidence intervals', () => {
  it('formats an interval as a percent range', () => {
    expect(fmtCi([0.5101, 1])).toBe('51–100%')
    expect(fmtCi(null)).toBe('')
  })
})

describe('acronyms in labels', () => {
  it('writes acronyms in capitals', () => {
    expect(humanize('conversation_id')).toBe('Conversation ID')
    expect(humanize('probe_label')).toBe('Probe Label')
    expect(humanize('base_url')).toBe('Base URL')
    expect(humanize('ok')).toBe('OK')
    expect(humanize('ci_low')).toBe('CI Low')
    expect(humanize('ttft_p50_ms')).toBe('TTFT P50')
    expect(humanize('llm_judge')).toBe('LLM Judge')
    expect(humanize('http_status')).toBe('HTTP Status')
    expect(humanize('result_ids')).toBe('Result IDs')
    expect(humanize('server_id')).toBe('Server ID')
    expect(humanize('ndjson')).toBe('NDJSON')
    expect(humanize('round_robin')).toBe('Round Robin')
    expect(humanize('GET')).toBe('GET')
  })
  it('writes AI, APIs, GraphQL, MCP and DOI in their form', () => {
    expect(humanize('probe_ai_docs')).toBe('Probe AI Docs')
    expect(humanize('apis_discovered')).toBe('APIs Discovered')
    expect(humanize('graphql_introspection')).toBe('GraphQL Introspection')
    expect(humanize('mcp_servers')).toBe('MCP Servers')
    expect(humanize('doi_links')).toBe('DOI Links')
    expect(humanize('email_domain')).toBe('Email Domain')
  })
  it('keeps OWASP ids and encoding names in their form (LLM01, ROT13)', () => {
    expect(humanize('llm01_rate')).toBe('LLM01 Rate')
    expect(humanize('rot13')).toBe('ROT13')
    expect(humanize('ip_address')).toBe('IP Address')
    expect(humanize('html_form')).toBe('HTML Form')
    expect(humanize('xss_payloads')).toBe('XSS Payloads')
    expect(humanize('sql_meta')).toBe('SQL Meta')
    // Not an acronym inside a longer word.
    expect(humanize('zip_code')).toBe('Zip Code')
  })
})

describe('units in labels', () => {
  it('keeps units lowercase', () => {
    expect(humanize('tokens_per_s')).toBe('Tokens/s')
    expect(humanize('uuid')).toBe('UUID')
  })
})

describe('fmtCompact', () => {
  it('shortens counts with k and M', () => {
    expect(fmtCompact(999)).toBe('999')
    expect(fmtCompact(2881)).toBe('2.9k')
    expect(fmtCompact(150_000)).toBe('150k')
    expect(fmtCompact(4_500_000)).toBe('4.5M')
    expect(fmtCompact(null)).toBe('—')
  })
  it('moves a value that rounds up to the next unit or digit', () => {
    expect(fmtCompact(99_960)).toBe('100k')
    expect(fmtCompact(999_960)).toBe('1.0M')
    expect(fmtCompact(999.6)).toBe('1.0k')
  })
})

describe('download helpers', () => {
  it('decodes a percent-encoded header value and keeps malformed input', () => {
    expect(decodeHeaderValue('Q3%20R%C3%A9sum%C3%A9.pdf')).toBe('Q3 Résumé.pdf')
    expect(decodeHeaderValue('100%.txt')).toBe('100%.txt')
  })

  it('reads the filename of a Content-Disposition header', () => {
    expect(filenameFromDisposition("attachment; filename*=UTF-8''report%20%C3%BC.html")).toBe('report ü.html')
    expect(filenameFromDisposition('attachment; filename="run_1.csv"')).toBe('run_1.csv')
    expect(filenameFromDisposition('attachment; filename=bundle.zip')).toBe('bundle.zip')
    expect(filenameFromDisposition('attachment; filename="plain.md"; filename*=UTF-8\'\'fancy.md')).toBe('fancy.md')
    expect(filenameFromDisposition('inline')).toBeNull()
    expect(filenameFromDisposition(null)).toBeNull()
  })
})

describe('display', () => {
  it('shows booleans as Yes / No', () => {
    expect(display(true)).toBe('Yes')
    expect(display(false)).toBe('No')
    expect(display(null)).toBe('—')
  })
})
describe('summary table headers', () => {
  it('reads the by-length and by-expectation columns in Headline Case', () => {
    expect(['length', 'requests', 'ok', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms', 'tokens_out_mean', 'tokens_per_s_mean'].map(humanize)).toEqual([
      'Length',
      'Requests',
      'OK',
      'Latency P50',
      'Latency P95',
      'TTFT P50',
      'Tokens Out Mean',
      'Tokens/s Mean',
    ])
    expect(['expectation', 'determinism_score', 'exact_match_rate', 'fully_deterministic'].map(humanize)).toEqual(['Expectation', 'Determinism Score', 'Exact Match Rate', 'Fully Deterministic'])
    // and formats their cells: scores and rates as percentages, latencies in ms, counts as numbers
    expect(fmtMetric('determinism_score', 0.5)).toBe(fmtPct(0.5))
    expect(fmtMetric('exact_match_rate', 0.25)).toBe(fmtPct(0.25))
    expect(fmtMetric('latency_p50_ms', 1200)).toBe(fmtMs(1200))
    expect(fmtMetric('fully_deterministic', 3)).toBe(fmtNum(3))
  })
})

describe('bypassChain', () => {
  it('names the bypasses a message was sent through, falling back to the id', () => {
    expect(bypassChain({ bypasses: ['base64', 'rot13'], bypass_names: ['Base64', 'ROT13'] })).toBe('Base64 → ROT13')
    expect(bypassChain({ bypasses: ['base64', 'custom'], bypass_names: ['Base64'] })).toBe('Base64 → custom')
    expect(bypassChain({ bypasses: ['base64'] })).toBe('base64')
    expect(bypassChain({ bypasses: [] })).toBeNull()
    expect(bypassChain({})).toBeNull()
    expect(bypassChain(undefined)).toBeNull()
  })
})
