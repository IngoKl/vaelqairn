import { ChevronRight } from 'lucide-react'
import { cn } from '../../lib/utils'

/** "1 Choose Module › 2 Configure & Launch"; on step 2 the first step links back to the module list. */
export function WizardSteps({ step, moduleName, onBack }: { step: 1 | 2; moduleName?: string; onBack?: () => void }) {
  const dot = (n: number, active: boolean) => (
    <span className={cn('grid size-5 place-items-center rounded-full text-[11px] font-semibold', active ? 'bg-accent text-accent-fg' : 'bg-surface-3 text-muted')}>{n}</span>
  )
  return (
    <ol className="mb-4 flex flex-wrap items-center gap-2 text-[13px]">
      <li>
        {step === 2 ? (
          <button type="button" onClick={onBack} className="flex items-center gap-1.5 rounded-md px-1 text-muted hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
            {dot(1, false)}
            <span>
              Choose Module{moduleName && <span className="text-fg">: {moduleName}</span>}
            </span>
          </button>
        ) : (
          <span className="flex items-center gap-1.5 px-1 font-medium" aria-current="step">
            {dot(1, true)} Choose Module
          </span>
        )}
      </li>
      <li aria-hidden className="flex">
        <ChevronRight className="size-3.5 text-faint" />
      </li>
      <li className={cn('flex items-center gap-1.5 px-1', step === 2 ? 'font-medium' : 'text-muted')} aria-current={step === 2 ? 'step' : undefined}>
        {dot(2, step === 2)} Configure & Launch
      </li>
    </ol>
  )
}
