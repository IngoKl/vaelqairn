import { useQuery } from '@tanstack/react-query'
import { FileJson, X } from 'lucide-react'
import { useRef, useState } from 'react'
import { keys } from '../../../api/hooks'
import { targetImportApi } from '../../../api/targetImport'
import { prepareInput, type ImportInput } from '../../../lib/importInput'
import { cn, readFileText } from '../../../lib/utils'
import { Markdown } from '../../markdown'
import { Button, Field, Input, LoadError, TabPanel, Tabs, Textarea } from '../../ui'

/** The one input of the import: paste or drop anything, the backend recognises the format. */
export function SourceStep({ input, onInput, message, onMessage, onError }: { input: ImportInput | null; onInput: (v: ImportInput | null) => void; message: string; onMessage: (v: string) => void; onError: (e: unknown) => void }) {
  const { data: importers = [], error } = useQuery({ queryKey: keys.importers, queryFn: targetImportApi.importers, staleTime: Infinity })
  const [tab, setTab] = useState<string | null>(null)
  const file = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const shown = tab ?? importers[0]?.id ?? ''

  const take = (content: string, name = '') => {
    onError(null)
    try {
      onInput(content || name ? prepareInput(content, name) : null)
    } catch (e) {
      onInput(null)
      onError(e)
    }
  }
  const openFile = async (f: File) => {
    try {
      // Not ``f.text()``: PowerShell saves a copied command as UTF-16, which that reads as UTF-8.
      take((await readFileText(f)).text, f.name)
    } catch (e) {
      onError(e)
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div
        onDragOver={(e) => {
          if (!e.dataTransfer.types.includes('Files')) return
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          if (!e.dataTransfer.files[0]) return
          e.preventDefault()
          setOver(false)
          void openFile(e.dataTransfer.files[0])
        }}
        className={cn('flex flex-col gap-2 rounded-lg border border-dashed p-4', over ? 'border-accent bg-accent-soft' : 'border-line')}
      >
        {input?.file ? (
          <div role="status" className="flex items-center gap-3 rounded-md border border-line bg-surface px-3 py-3 text-[13px]">
            <FileJson className="size-6 shrink-0 text-accent" />
            <span className="min-w-0 flex-1">
              <span className="block font-medium break-all">{input.file}</span>
              <span className="text-xs text-muted">{input.about}</span>
            </span>
            <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={() => onInput(null)}>
              Remove
            </Button>
          </div>
        ) : (
          <Textarea rows={9} aria-label="Paste What the Browser Sent" className="font-mono text-xs" spellCheck={false} autoFocus value={input?.content ?? ''} onChange={(e) => take(e.target.value)} placeholder={importers.find((i) => i.placeholder)?.placeholder} />
        )}
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
          <span>{input?.file ? 'Drop another file here, or' : 'Paste above, drop a file here, or'}</span>
          <Button size="sm" onClick={() => file.current?.click()}>
            Choose File
          </Button>
          <span className="ml-auto">The format is recognised. Nothing is sent to the system.</span>
        </div>
        <input
          ref={file}
          type="file"
          accept={importers.flatMap((i) => i.accept).join(',') || undefined}
          className="hidden"
          aria-label="Import File"
          onChange={(e) => {
            const chosen = e.target.files?.[0]
            e.target.value = '' // the same file can be chosen again
            if (chosen) void openFile(chosen)
          }}
        />
      </div>

      <Field label="Message You Sent (Optional)" help="A message you typed in the chat meanwhile. It finds the right request when there are many; without it, the most chat-like one is taken.">
        <Input value={message} onChange={(e) => onMessage(e.target.value)} />
      </Field>

      {error ? (
        <LoadError what="the formats" error={error} />
      ) : (
        importers.length > 0 && (
          <section aria-label="How to Get It">
            <h3 className="mb-2 text-[13px] font-semibold">How to Get It</h3>
            <Tabs value={shown} onValueChange={setTab} tabs={importers.map((i) => ({ id: i.id, label: i.label }))}>
              {importers.map((i) => (
                <TabPanel key={i.id} value={i.id} className="flex flex-col gap-2 pt-1">
                  <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px]">
                    {i.steps.map((s) => (
                      <li key={s}>
                        <Markdown text={s} />
                      </li>
                    ))}
                  </ol>
                  {i.note && <p className="text-xs text-muted">{i.note}</p>}
                </TabPanel>
              ))}
            </Tabs>
          </section>
        )
      )}
    </div>
  )
}
