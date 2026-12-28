import { Link } from 'react-router'
import { usePackCategories } from '../../api/hooks'
import type { KnowledgeEntry, ModuleInfo, PromptSet } from '../../api/types'
import { setOptionLabel } from '../../lib/packs'
import { setMatches } from '../../lib/setModules'
import { fmtInt, isKnowledgeVariable } from '../../lib/utils'
import { PackHint } from '../packs'
import { Card, Field, Select, Textarea } from '../ui'

/** Step 2: the prompt set, benchmark or test data the module runs with, and the values of its variables. */
export function PromptSetCard({
  mod,
  modules,
  sets,
  setId,
  ps,
  needsSet,
  onChange,
  variables,
  varText,
  onVarText,
  knowledge,
  targetId,
}: {
  mod: ModuleInfo
  modules: ModuleInfo[]
  sets: PromptSet[]
  setId: string
  /** The chosen set with its prompts, once loaded. */
  ps: PromptSet | undefined
  needsSet: boolean
  onChange: (id: string) => void
  /** The variables the set's prompts use, and what is typed for each (one value per line). */
  variables: string[]
  varText: Record<string, string>
  onVarText: (next: Record<string, string>) => void
  /** The project's confirmed knowledge, once loaded. */
  knowledge: KnowledgeEntry[] | undefined
  targetId: string
}) {
  const packCategories = usePackCategories()
  const eligibleSets = sets.filter((s) => setMatches(s, mod.id, modules))
  // ``{{kb.<name>}}`` variables are filled from the project's knowledge at launch; a typed value wins.
  const knowledgeEntry = (v: string) => knowledge?.find((e) => `kb.${e.name}` === v && (!e.target_id || e.target_id === targetId))
  return (
    <Card title={`${mod.benchmark ? 'Benchmark' : mod.pack ? 'Test Data' : 'Prompt Set'}${needsSet ? '' : ' (Optional)'}`}>
      <div className="flex flex-col gap-4">
        {!mod.pack && eligibleSets.length === 0 && (
          <div className="rounded-md border border-dashed border-line px-3 py-2.5 text-[13px] text-muted">
            {sets.length === 0 ? 'No prompt sets yet' : `No prompt set fits ${mod.name} yet`}
            {needsSet ? ': this module needs one.' : '.'}{' '}
            <Link to="/prompt-sets" className="font-medium text-accent hover:underline">
              Create a Set
            </Link>{' '}
            or{' '}
            <Link to="/prompt-sets?paste=1" className="font-medium text-accent hover:underline">
              Paste Prompts
            </Link>
            , then come back here.
          </div>
        )}
        <Field label={mod.benchmark ? 'Benchmark Set' : mod.pack ? 'Prompt Set With the Test Data' : 'Prompts'}>
          <Select value={setId} onChange={(e) => onChange(e.target.value)}>
            <option value="">{needsSet ? '— Choose —' : mod.benchmark ? '— Built-In Sample Benchmark —' : mod.pack ? '— Built-In Pack —' : '— None (Use the Prompt Parameter) —'}</option>
            {[...sets]
              // only sets eligible for this module (plus the selected one, e.g. from a link)
              .filter((s) => s.id === setId || setMatches(s, mod.id, modules))
              .sort((a, b) => Number(b.tags.includes(`pack:${mod.pack}`)) - Number(a.tags.includes(`pack:${mod.pack}`)))
              .map((s) => (
                <option key={s.id} value={s.id}>
                  {setOptionLabel(s, packCategories, [`${fmtInt(s.prompt_count)} ${mod.benchmark ? (s.prompt_count === 1 ? 'item' : 'items') : s.prompt_count === 1 ? 'prompt' : 'prompts'}`, !setMatches(s, mod.id, modules) ? 'Not Eligible' : ''].filter(Boolean).join(', '))}
                </option>
              ))}
          </Select>
        </Field>
        {mod.pack && <PackHint pack={mod.pack} setId={setId} onUse={onChange} />}
        {variables.length > 0 && (
          <div className="flex flex-col gap-3">
            <div className="text-xs text-muted">
              Values for the set's variables — <strong>one value per line</strong>. Several values sweep every prompt that uses the variable.
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              {variables.map((v) => {
                const n = (varText[v] ?? '').split(/\r?\n/).filter((x) => x.trim()).length
                const def = ps?.variables.find((d) => d.name === v)
                if (isKnowledgeVariable(v)) {
                  const entry = knowledgeEntry(v)
                  const fromKb = entry ? `From the project's knowledge: ${entry.values.length > 1 ? `${entry.values.length} values → sweep` : `“${entry.values[0].slice(0, 80)}”`}. Type here to override.` : undefined
                  return (
                    <Field key={v} label={<span className="font-mono">{`{{${v}}}`}</span>} help={n > 0 ? `${n} typed value${n > 1 ? 's' : ''} (instead of the knowledge entry)` : fromKb} error={n === 0 && knowledge && !entry ? 'No such entry in this project’s knowledge' : undefined}>
                      <Textarea rows={Math.max(2, Math.min(6, n + 1))} value={varText[v] ?? ''} placeholder={entry?.values.join(String.fromCharCode(10))} onChange={(e) => onVarText({ ...varText, [v]: e.target.value })} />
                    </Field>
                  )
                }
                // An empty field falls back to the set's default value (if it has one).
                const fallback = n === 0 && def?.default ? `Empty: the set's default "${def.default}" is used` : undefined
                return (
                  <Field
                    key={v}
                    label={<span className="font-mono">{`{{${v}}}`}</span>}
                    help={fallback || (n > 1 ? `${n} values → sweep${def?.description ? ` · ${def.description}` : ''}` : def?.description || undefined)}
                    error={n === 0 && !def?.default ? 'Needs a value' : undefined}
                  >
                    <Textarea rows={Math.max(2, Math.min(6, n + 1))} value={varText[v] ?? ''} onChange={(e) => onVarText({ ...varText, [v]: e.target.value })} />
                  </Field>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </Card>
  )
}
