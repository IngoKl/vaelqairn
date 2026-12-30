import { placeholderSegments } from '../lib/targetConfig'

/** A template with its ``{{placeholders}}`` marked. */
export function Highlighted({ text }: { text: string }) {
  return (
    <>
      {placeholderSegments(text).map((s, i) =>
        s.placeholder ? (
          <mark key={i} className="rounded bg-accent-soft px-0.5 font-semibold text-accent">
            {s.text}
          </mark>
        ) : (
          <span key={i}>{s.text}</span>
        ),
      )}
    </>
  )
}
