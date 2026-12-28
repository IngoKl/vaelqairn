/** Pure helpers for importing a target from a HAR file (what a browser's developer tools export of the Network tab). */
import { fmtInt } from './utils'

export interface HarFile {
  /** The file's name, or what to call pasted text. */
  name: string
  har: Record<string, unknown>
  requests: number
}

type Json = Record<string, unknown>
const isObject = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v)

const STATIC_TYPE = /^(image|font|stylesheet|script|media|manifest)$/i
const STATIC_MIME = /^(image|font|audio|video)\/|^text\/css|javascript|wasm/i

/** Whether pasted text is a HAR file (Chrome's "Copy all as HAR") rather than a cURL command. */
export function looksLikeHar(text: string): boolean {
  return /^\s*\{\s*"log"\s*:/.test(text.slice(0, 1000))
}

/** A recording without the contents of images, fonts, styles and scripts, which are most of a file and never hold a
 *  chat. The requests stay, so each keeps its number. */
export function slimHar(har: Json): Json {
  const log = har.log
  if (!isObject(log) || !Array.isArray(log.entries)) return har
  const entries = log.entries.map((e: unknown) => {
    if (!isObject(e) || !isObject(e.response) || !isObject(e.response.content)) return e
    const { text, ...content } = e.response.content
    const type = typeof e._resourceType === 'string' ? e._resourceType : ''
    const mime = typeof content.mimeType === 'string' ? content.mimeType : ''
    if (text === undefined || !(STATIC_TYPE.test(type) || STATIC_MIME.test(mime))) return e
    return { ...e, response: { ...e.response, content } }
  })
  return { log: { entries } }
}

/** Reads a HAR file; throws an Error that says what is wrong with another one. */
export function parseHar(text: string, name: string): HarFile {
  let data: unknown
  try {
    data = JSON.parse(text.replace(/^\uFEFF/, ''))
  } catch {
    throw new Error(`“${name}” is no HAR file: it isn't valid JSON. The export may have been cut off.`)
  }
  const log = isObject(data) ? data.log : null
  if (!isObject(data) || !isObject(log) || !Array.isArray(log.entries)) throw new Error(`“${name}” is no HAR file: it has no list of requests (log.entries).`)
  if (!log.entries.length) throw new Error(`“${name}” holds no requests. Open the Network tab first, then send a chat message and export.`)
  return { name, har: slimHar(data), requests: log.entries.length }
}

/** "3 requests" and the like. */
export function requestCount(n: number): string {
  return `${fmtInt(n)} request${n === 1 ? '' : 's'}`
}
