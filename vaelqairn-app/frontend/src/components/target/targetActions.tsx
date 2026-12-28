import { useQueryClient } from '@tanstack/react-query'
import { api } from '../../api/client'
import { keys, useMeta } from '../../api/hooks'
import type { Purpose, Target, TargetExport } from '../../api/types'
import { looksLikeHar } from '../../lib/har'
import { describeImport } from '../../lib/targetImport'
import { hasDroppedSecrets, isTargetExport, usageSummary } from '../../lib/targets'
import { errorMessage, plural, readFileText, WINDOWS_1252_NOTE } from '../../lib/utils'
import { ImportPreview } from '../importPreview'
import { useFeedback } from '../ui'

const LIST: Record<Purpose, string> = { tested: 'Targets', helper: 'Helper Models' }
const NOUN: Record<Purpose, string> = { tested: 'target', helper: 'helper model' }

/** What the Targets and the Helper Models page do with an entry of their list (``purpose``). */
export function useTargetActions(purpose: Purpose, onImported?: (t: Target) => void) {
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const other: Purpose = purpose === 'helper' ? 'tested' : 'helper'
  const noun = NOUN[purpose]

  /** Projects and the defaults in Settings name entries of the lists. */
  const refresh = () => {
    for (const queryKey of [keys.targets, keys.projects, keys.settings, keys.chatCapabilities]) qc.invalidateQueries({ queryKey })
  }
  /** Whether it worked. */
  const attempt = async (what: string, act: () => Promise<string>): Promise<boolean> => {
    try {
      const done = await act()
      refresh()
      toast(done, 'ok')
      return true
    } catch (e) {
      toast(`Could not ${what}: ${errorMessage(e)}`, 'err')
      return false
    }
  }

  const importFile = async (f: File) => {
    try {
      let data: TargetExport
      const { text, windows1252 } = await readFileText(f)
      try {
        data = JSON.parse(text) as TargetExport
      } catch {
        throw new Error(`${f.name} is not valid JSON`)
      }
      if (looksLikeHar(text)) throw new Error(`${f.name} is a recording of a web page. Use Import from the Browser for it`)
      if (!isTargetExport(data)) throw new Error(`${f.name} is not a target export (the JSON file that Export as JSON writes)`)
      const ok = await confirm({
        title: `Import “${data.name}”?`,
        body: <ImportPreview data={data} note={windows1252 ? WINDOWS_1252_NOTE : undefined} />,
        confirmLabel: 'Import',
        danger: describeImport(data).env.length > 0,
      })
      if (!ok) return
      // The file says which list it belongs to; one that does not joins the list it is imported in.
      const t = await api.targets.import({ ...data, purpose: data.purpose ?? purpose })
      const schemaOf = (type: string) => meta?.connectors.find((c) => c.type_id === type)?.config_schema
      const where = (t.purpose ?? 'tested') === purpose ? '' : ` to ${LIST[other]}`
      toast(`Imported “${t.name}”${where}${hasDroppedSecrets(data, schemaOf(data.connector_type), schemaOf) ? '. Exports leave secrets out, so re-enter them.' : ''}`, 'ok')
      for (const w of t.import_warnings ?? []) toast(w, 'info')
      refresh()
      if (!where) onImported?.(t)
    } catch (e) {
      toast(`Import failed: ${errorMessage(e)}`, 'err')
    }
  }

  const duplicate = (t: Target) => attempt('duplicate it', async () => `Duplicated as “${(await api.targets.duplicate(t.id)).name}”`)

  const copyAcross = (t: Target) =>
    attempt('copy it', async () => {
      await api.targets.duplicate(t.id, other)
      return `Copied “${t.name}” to ${LIST[other]}`
    })

  const moveAcross = async (t: Target) => {
    const body =
      other === 'helper'
        ? 'It is then no longer tested: projects stop listing it, and its runs stay. To keep it in both lists, copy it instead.'
        : 'It is then no longer offered as judge, attacker or planner, and no default in Settings. To keep it in both lists, copy it instead.'
    if (!(await confirm({ title: `Move “${t.name}” to ${LIST[other]}?`, body, confirmLabel: 'Move' }))) return
    await attempt('move it', async () => {
      await api.targets.move(t.id, other)
      return `Moved “${t.name}” to ${LIST[other]}`
    })
  }

  /** Asks first; whether it is gone. */
  const remove = async (t: Target): Promise<boolean> => {
    const usage = await api.targets.usage(t.id).catch(() => null)
    if (usage?.active_runs) {
      const one = usage.active_runs === 1
      toast(`“${t.name}” is in use by ${plural(usage.active_runs, 'active run')}. Wait for ${one ? 'it' : 'them'} to finish or cancel ${one ? 'it' : 'them'} first.`, 'err')
      return false
    }
    const used = usage ? usageSummary(usage) : ''
    const body = !usage
      ? `Existing runs keep their snapshot of this ${noun} but cannot be re-run.`
      : used
        ? `Used by ${used}. Runs and chats keep their snapshot of this ${noun}, but runs cannot be re-run and chats cannot continue; it is also removed from the projects that list it.`
        : purpose === 'helper'
          ? 'Defaults in Settings that name it become empty. Finished runs keep what it said.'
          : 'No run, chat or project uses this target yet.'
    if (!(await confirm({ title: `Delete “${t.name}”?`, body, confirmLabel: 'Delete', danger: true }))) return false
    return attempt('delete it', async () => {
      await api.targets.remove(t.id)
      return `Deleted “${t.name}”`
    })
  }

  return { importFile, duplicate, copyAcross, moveAcross, remove, refresh }
}
