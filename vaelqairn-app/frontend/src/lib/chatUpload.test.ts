import { describe, expect, it } from 'vitest'
import { fmtBytes, uploadDetails, uploadOf } from './chatUpload'

describe('uploadOf', () => {
  it('reads meta.upload and ignores ordinary messages', () => {
    expect(uploadOf({ meta: {} })).toBeNull()
    expect(uploadOf({ meta: { upload: 'x' } })).toBeNull()
    const u = uploadOf({ meta: { upload: { id: 7, filename: 'a.txt', content_type: 'text/plain', size: 12, chars: 12, guards: [] } } })
    expect(u?.id).toBe('7')
    expect(u?.filename).toBe('a.txt')
    expect(uploadOf({ meta: { upload: { id: null, filename: 'b.pdf' } } })?.id).toBeNull()
  })
})

describe('fmtBytes', () => {
  it('uses decimal units like the backend', () => {
    expect(fmtBytes(999)).toBe('999 B')
    expect(fmtBytes(12_345)).toBe('12.3 kB')
    expect(fmtBytes(2_500_000)).toBe('2.5 MB')
  })
})

describe('uploadDetails', () => {
  it('lists what the target reported beyond the file, skipping objects', () => {
    const u = uploadOf({ meta: { upload: { id: 'DOC-1', filename: 'a', content_type: 't', size: 1, sha256: 'x', chars: 40, blocked: false, guards: [] } } })!
    expect(uploadDetails(u)).toEqual([
      ['chars', '40'],
      ['blocked', 'false'],
    ])
  })
})
