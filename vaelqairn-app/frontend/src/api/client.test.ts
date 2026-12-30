import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, formatDetail, request } from './client'

// Error bodies as the backend sends them (captured from a running server).
const BODY_422 = {
  detail: [
    { type: 'string_type', loc: ['body', 'title'], msg: 'Input should be a valid string', input: 5 },
    { type: 'literal_error', loc: ['body', 'severity'], msg: "Input should be 'critical', 'high', 'medium', 'low' or 'info'", input: 'bogus' },
  ],
}
const QUERY_422 = { detail: [{ type: 'int_parsing', loc: ['query', 'limit'], msg: 'Input should be a valid integer, unable to parse string as an integer', input: 'abc' }] }

describe('formatDetail', () => {
  it('joins validation errors as "field: message"', () => {
    expect(formatDetail(BODY_422.detail)).toBe("title: Input should be a valid string; severity: Input should be 'critical', 'high', 'medium', 'low' or 'info'")
  })

  it('drops the request part of a query or path error, not only "body"', () => {
    expect(formatDetail(QUERY_422.detail)).toBe('limit: Input should be a valid integer, unable to parse string as an integer')
  })

  it('keeps a field named "body" inside the path', () => {
    const detail = [{ loc: ['body', 'channels', 0, 'request', 'body'], msg: 'Input should be a valid dictionary' }]
    expect(formatDetail(detail)).toBe('channels.0.request.body: Input should be a valid dictionary')
  })

  it('shows plain text and other shapes as they are', () => {
    expect(formatDetail('Run not found')).toBe('Run not found')
    expect(formatDetail([{ loc: ['body'], msg: 'Field required' }])).toBe('Field required')
    expect(formatDetail({ code: 1 })).toBe('{"code":1}')
    expect(formatDetail(null)).toBe('')
  })
})

describe('request errors', () => {
  afterEach(() => vi.unstubAllGlobals())

  const respond = (status: number, body: string, type = 'application/json') =>
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(body, { status, headers: { 'content-type': type } }))))

  it("reads FastAPI's detail into the message", async () => {
    respond(404, JSON.stringify({ detail: 'Run not found' }))
    await expect(request('GET', '/runs/x')).rejects.toMatchObject({ status: 404, message: 'Run not found', detail: 'Run not found' })
  })

  it('turns a 422 list into readable text and keeps the raw list', async () => {
    respond(422, JSON.stringify(BODY_422))
    const e = await request('POST', '/findings', {}).catch((x: unknown) => x)
    expect(e).toBeInstanceOf(ApiError)
    expect((e as ApiError).message).toMatch(/^title: Input should be a valid string; severity: /)
    expect((e as ApiError).detail).toEqual(BODY_422.detail)
  })

  it('uses the text of a non-JSON error (a 500 or the Host check)', async () => {
    respond(500, 'Internal Server Error', 'text/plain')
    await expect(request('GET', '/meta')).rejects.toMatchObject({ status: 500, message: 'Internal Server Error' })
  })

  it('reads nothing from an empty 204 reply', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(null, { status: 204, headers: { 'content-type': 'application/json' } }))))
    await expect(request('DELETE', '/assessment-sets/x')).resolves.toBeUndefined()
  })

  it('reports an unreachable server in words', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))))
    await expect(request('GET', '/meta')).rejects.toMatchObject({ status: 0, message: expect.stringMatching(/Could not reach/) as unknown })
  })
})
