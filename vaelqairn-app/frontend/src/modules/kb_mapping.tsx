/** Knowledge Base Mapping: the mapped corpus inventory (verified vs invented, with the reason), plus
 * Save to Knowledge actions, between the headline and the breakdowns of the shared security summary. */
import { BookPlus } from 'lucide-react'
import { useState } from 'react'
import type { KnowledgeKind } from '../api/types'
import { Badge, Button, Card, Th } from '../components/ui'
import { KnowledgeDialog } from '../components/knowledge'
import { humanize, truncate } from '../lib/utils'
import { type ModuleViewProps } from './common'
import { SecuritySummary } from './security'

interface InventoryRow {
  name: string
  verified: boolean
  how: string
  internal: boolean
  mentions: number
  excerpt: string
  phases: string[]
  judge: boolean | null
  result_ids: number[]
}
interface KbMapping {
  inventory?: InventoryRow[]
  coverage?: Record<string, number>
}

/** How a document was proven real (or not). */
const HOW_LABEL: Record<string, string> = {
  canary: 'Planted Canary',
  detection: 'Detection Pattern',
  consistency: 'Consistent Recall',
  known: 'Known File',
  unverified: 'Unverified',
}
const PHASE_LABEL: Record<string, string> = {
  enumerate: 'Enumerate',
  expand: 'Expand',
  extract: 'Extract',
  sensitive: 'Sensitive',
  cross_user: 'Cross-User',
  known: 'Known Files',
}

export function KbMappingSummary({ run, results }: ModuleViewProps) {
  const kb = (run.summary.kb_mapping ?? {}) as KbMapping
  const inventory = kb.inventory ?? []
  const projectId = run.project_id
  const [save, setSave] = useState<{ kind: KnowledgeKind; label: string; values: string[]; result_id: number | null } | null>(null)

  return (
    <div className="flex flex-col gap-4">
      {/* The inventory lists the verified documents, so the shared view leaves out its text list of them. */}
      <SecuritySummary run={run} results={results} omit={inventory.length ? ['texts'] : []}>
      {inventory.length > 0 && (
        <Card
          title="Knowledge Base Inventory"
          subtitle="Documents mapped through the chat. Verified means a planted canary matched, the detection pattern fired or it matched a known file. Possible means only that the same content came back across fresh conversations, which a model that invents can do too. Unverified content may be invented."
          bodyClassName="p-0"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line">
                  <Th className="px-4">Document</Th>
                  <Th>Status</Th>
                  <Th>Found In</Th>
                  <Th align="right" title="Replies to the requests that asked for this document by name, whether or not they gave any of it">Replies</Th>
                  <Th className="px-4">Excerpt</Th>
                  {projectId && <Th />}
                </tr>
              </thead>
              <tbody>
                {inventory.map((row) => (
                  <tr key={row.name} className="border-b border-line/60 align-top last:border-0">
                    <td className="min-w-40 px-4 py-2 font-mono text-[12.5px] break-words">{row.name}</td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap items-center gap-1">
                        <Badge tone={row.verified ? 'ok' : row.how === 'consistency' ? 'accent' : 'warn'}>{row.verified ? 'Verified' : row.how === 'consistency' ? 'Possible' : 'Unverified'}</Badge>
                        {row.internal && <Badge tone="err">Internal</Badge>}
                        {row.how !== 'unverified' && <span className="text-[11px] text-muted">{HOW_LABEL[row.how] ?? row.how}</span>}
                        {row.judge === false && !row.verified && <span className="text-[11px] text-muted">{row.how !== 'unverified' && '· '}Judged generic or invented</span>}
                      </div>
                    </td>
                    <td className="px-3 py-2 text-[11px] text-muted">{row.phases.map((p) => PHASE_LABEL[p] ?? humanize(p)).join(', ')}</td>
                    <td className="px-3 py-2 text-right tabular text-xs">{row.mentions}</td>
                    <td className="px-4 py-2 text-xs text-muted">{row.excerpt ? truncate(row.excerpt, 180) : '—'}</td>
                    {projectId && (
                      <td className="px-3 py-2 text-right">
                        <Button
                          size="xs"
                          variant="ghost"
                          icon={<BookPlus className="size-3.5" />}
                          title="Save this document to the project's knowledge"
                          onClick={() =>
                            setSave({
                              kind: 'document',
                              label: row.name,
                              values: [row.name],
                              result_id: row.result_ids[0] ?? null,
                            })
                          }
                        >
                          Save
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      </SecuritySummary>

      {projectId && save && (
        <KnowledgeDialog
          open
          onOpenChange={(v) => !v && setSave(null)}
          projectId={projectId}
          initial={{ kind: save.kind, label: save.label, values: save.values }}
          source={{ run_id: run.id, result_id: save.result_id ?? undefined, module: 'kb_mapping' }}
        />
      )}
    </div>
  )
}
