import { describe, expect, it } from 'vitest'
import { ApiError } from '../api/client'
import { isChunkLoadError, serverDownAfter } from './Layout'

describe('isChunkLoadError', () => {
  it('recognizes a page whose code could not be downloaded, in each browser', () => {
    expect(isChunkLoadError(new TypeError('Failed to fetch dynamically imported module: http://127.0.0.1:8321/assets/Runs-abc.js'))).toBe(true)
    expect(isChunkLoadError(new TypeError('error loading dynamically imported module: http://x/assets/a.js'))).toBe(true)
    expect(isChunkLoadError(new TypeError('Importing a module script failed.'))).toBe(true)
    expect(isChunkLoadError(new TypeError("Cannot read properties of undefined (reading 'map')"))).toBe(false)
  })
})

describe('serverDownAfter', () => {
  it('counts only an unreachable server as down; any answer, even an error, as up', () => {
    expect(serverDownAfter({ type: 'error', error: new ApiError(0, 'Could not reach the Vaelqairn server.') })).toBe(true)
    expect(serverDownAfter({ type: 'error', error: new ApiError(500, 'Internal Server Error') })).toBe(false)
    expect(serverDownAfter({ type: 'success' })).toBe(false)
    expect(serverDownAfter({ type: 'fetch' })).toBeNull()
  })
})
