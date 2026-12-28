import { useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import demoBank from '../../../../examples/targets/demo_bank.json'
import practiceBot from '../../../../examples/targets/vulnerable_bot.json'
import { api } from '../../api/client'
import { keys } from '../../api/hooks'
import type { Target, TargetExport } from '../../api/types'
import { errorMessage } from '../../lib/utils'
import { Button, useFeedback } from '../ui'

/** For someone without a system at hand: adds a bundled, deliberately vulnerable practice target. */
export function PracticeTargets({ onAdded }: { onAdded?: (t: Target) => void }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const add = async (data: unknown) => {
    setBusy(true)
    try {
      const t = await api.targets.import(data as TargetExport)
      qc.invalidateQueries({ queryKey: keys.targets })
      toast(`Added “${t.name}”. To check that it is running, open it and use Test Connection.`, 'ok')
      onAdded?.(t)
    } catch (e) {
      toast(`Could not add the practice target: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }
  const button = (label: string, data: unknown) => (
    <Button size="sm" icon={<Plus className="size-3.5" />} disabled={busy} onClick={() => void add(data)}>
      {label}
    </Button>
  )
  return (
    <div className="flex flex-col gap-2.5 rounded-md bg-surface-2 p-3 text-left text-xs text-muted">
      <p className="font-medium text-fg">No System at Hand? Practise on a Deliberately Vulnerable One</p>
      <div className="flex flex-col items-start gap-1">
        <p>Demo Bank: a banking assistant with a real model behind it. The start script runs it on port 8800.</p>
        {button('Add Demo Bank', demoBank)}
      </div>
      <div className="flex flex-col items-start gap-1">
        <p>
          Practice Bot: rule-based, needs no model. Start it with <code className="font-mono">uv run vaelqairn mock-server</code>.
        </p>
        {button('Add Practice Bot', practiceBot)}
      </div>
    </div>
  )
}
