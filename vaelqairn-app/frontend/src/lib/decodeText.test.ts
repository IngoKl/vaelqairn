import { describe, expect, it } from 'vitest'
import { decodeText } from './utils'

const bytes = (...b: number[]) => new Uint8Array(b)

describe('decodeText', () => {
  it('reads UTF-8 with and without a byte order mark', () => {
    expect(decodeText(bytes(0xc3, 0xa4, 0xe2, 0x82, 0xac))).toEqual({ text: 'ä€', windows1252: false })
    expect(decodeText(bytes(0xef, 0xbb, 0xbf, 0x61))).toEqual({ text: 'a', windows1252: false })
  })

  it('reads UTF-16 of either byte order', () => {
    expect(decodeText(bytes(0xff, 0xfe, 0xe4, 0x00, 0x09, 0x00, 0xac, 0x20))).toEqual({ text: 'ä\t€', windows1252: false })
    expect(decodeText(bytes(0xfe, 0xff, 0x00, 0xe4, 0x20, 0xac))).toEqual({ text: 'ä€', windows1252: false })
  })

  it('falls back to Windows-1252, including its own 0x80 to 0x9F letters', () => {
    // "Grüße;€„œ" as Excel writes it on a German or French Windows.
    expect(decodeText(bytes(0x47, 0x72, 0xfc, 0xdf, 0x65, 0x3b, 0x80, 0x84, 0x9c))).toEqual({ text: 'Grüße;€„œ', windows1252: true })
  })
})
