import { lazy } from 'react'

/** The import wizard, loaded when it first opens: the editor doesn't need its code before. */
export const ImportWizard = lazy(() => import('./ImportWizard').then((m) => ({ default: m.ImportWizard })))
