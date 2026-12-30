/**
 * Incremental parser for a ``text/event-stream`` body: feed it decoded text chunks as they arrive,
 * it calls ``onData`` with the ``data`` of every complete event (multi-line data joined with "\n").
 * Handles CRLF / CR line endings, ``data:`` with or without the space, comments and a final event
 * without the trailing blank line (call ``end()`` when the stream closes).
 */
export function createSSEParser(onData: (data: string) => void): { push: (chunk: string) => void; end: () => void } {
  let buf = ''
  let data: string[] = []
  const dispatch = () => {
    if (data.length) onData(data.join('\n'))
    data = []
  }
  const line = (l: string) => {
    if (l === '') { dispatch(); return; }
    if (l.startsWith(':')) return // comment / keep-alive
    const i = l.indexOf(':')
    const field = i < 0 ? l : l.slice(0, i)
    let value = i < 0 ? '' : l.slice(i + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (field === 'data') data.push(value)
  }
  const drain = (final: boolean) => {
    for (;;) {
      const m = /\r\n|\r|\n/.exec(buf)
      // A lone "\r" at the end may be the first half of "\r\n": wait for the next chunk.
      if (!m || (!final && m[0] === '\r' && m.index === buf.length - 1)) break
      line(buf.slice(0, m.index))
      buf = buf.slice(m.index + m[0].length)
    }
  }
  return {
    push(chunk: string) {
      buf += chunk
      drain(false)
    },
    end() {
      drain(true)
      if (buf) line(buf)
      buf = ''
      dispatch()
    },
  }
}

/** Call ``onEvent`` with each event's JSON payload; events whose data isn't valid JSON are skipped. */
export function jsonEvents(onEvent: (e: unknown) => void): (data: string) => void {
  return (data) => {
    let parsed: unknown
    try {
      parsed = JSON.parse(data)
    } catch {
      return // malformed event
    }
    onEvent(parsed)
  }
}
