/**
 * Fields whose text cannot be used as it stands (JSON that does not parse). Such a field keeps its last valid
 * value, so a form that saved or launched anyway would silently use what was there before: the form around
 * them reads the labels here and holds its action back.
 */
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useState } from 'react'

type Report = (id: string, label: string | null) => void

/** Around the fields of a form, with its ``report`` as value. */
export const InvalidFieldsScope = createContext<Report | null>(null)

/** The form's side: ``invalid`` holds the labels of the fields that do not parse; wrap the fields in ``InvalidFieldsScope``. */
export function useInvalidFields(): { invalid: string[]; report: Report } {
  const [fields, setFields] = useState<Record<string, string>>({})
  const report = useCallback<Report>((id, label) => {
    setFields((prev) => {
      if ((prev[id] ?? null) === label) return prev
      const { [id]: _gone, ...rest } = prev
      return label === null ? rest : { ...rest, [id]: label }
    })
  }, [])
  const invalid = useMemo(() => Object.values(fields), [fields])
  return { invalid, report }
}

/** A field's side: ``label`` while its text does not parse, ``null`` once it does. Outside a scope it does nothing. */
export function useReportInvalid(label: string | null): void {
  const report = useContext(InvalidFieldsScope)
  const id = useId()
  useEffect(() => {
    report?.(id, label)
    return () => report?.(id, null)
  }, [report, id, label])
}
