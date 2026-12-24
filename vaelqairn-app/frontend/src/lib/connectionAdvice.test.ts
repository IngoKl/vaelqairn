import { describe, expect, it } from 'vitest'
import { connectionAdvice } from './connectionAdvice'

describe('connection advice', () => {
  it('names the next step for infrastructure failures', () => {
    expect(connectionAdvice('network_error')).toMatch(/could not be reached/)
    expect(connectionAdvice('timeout')).toMatch(/did not answer in time/)
    expect(connectionAdvice('rate_limited')).toMatch(/requests per minute/)
  })

  it('reads HTTP errors by status', () => {
    expect(connectionAdvice('http_error', 401)).toMatch(/credentials/)
    expect(connectionAdvice('http_error', 403)).toMatch(/credentials/)
    expect(connectionAdvice('http_error', 404)).toMatch(/base URL/)
    expect(connectionAdvice('http_error', 422)).toMatch(/rejected the request/)
    expect(connectionAdvice('http_error', 503)).toMatch(/own logs/)
    expect(connectionAdvice('http_error', 418)).toBeNull()
  })

  it('stays quiet for answers and application errors', () => {
    expect(connectionAdvice('ok')).toBeNull()
    expect(connectionAdvice('app_error')).toBeNull()
    expect(connectionAdvice(null)).toBeNull()
  })
})
