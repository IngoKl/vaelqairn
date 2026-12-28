import { SquareTerminal } from 'lucide-react'
import { lazy, Suspense, useState } from 'react'
import type { Target } from '../api/types'
import { Button } from './ui'

/** The import wizard (cURL, HAR), loaded when it first opens: the Targets page doesn't need its code before. */
export const CurlImportDialog = lazy(() => import('./CurlImport').then((m) => ({ default: m.CurlImportDialog })))

/** The "Import from cURL or HAR" button with its dialog; ``onCreated`` gets the new target (e.g. to open its editor). */
export function CurlImportButton({ onCreated }: { onCreated: (t: Target) => void }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button icon={<SquareTerminal className="size-3.5" />} onClick={() => setOpen(true)}>
        Import from cURL or HAR
      </Button>
      {open && (
        <Suspense fallback={null}>
          <CurlImportDialog
            onClose={() => setOpen(false)}
            onCreated={(t) => {
              setOpen(false)
              onCreated(t)
            }}
          />
        </Suspense>
      )}
    </>
  )
}
