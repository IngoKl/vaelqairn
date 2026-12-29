/** What the import is given, before it goes to the backend, which recognizes the format. Pure helpers. */
import { looksLikeHar, parseHar, requestCount } from './har'
import { fmtInt } from './utils'

export interface ImportInput {
  content: string
  /** The file's name; '' for pasted text. */
  file: string
  /** What is in it, for people ("12 requests"). */
  about: string
}

/** A file or a large paste, ready to send: a recording goes without its images and scripts, which are most of it.
 *  Throws an Error that says what is wrong with a file that is cut off. */
export function prepareInput(content: string, file = ''): ImportInput {
  const text = content.replace(/^\uFEFF/, '')
  if (looksLikeHar(text) || /\.har$/i.test(file)) {
    const har = parseHar(text, file || 'The pasted text')
    return { content: JSON.stringify(har.har), file: file || 'Pasted recording', about: requestCount(har.requests) }
  }
  return { content: text, file, about: file ? `${fmtInt(text.length)} characters` : '' }
}
