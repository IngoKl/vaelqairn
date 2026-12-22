/** Paste prompts as text, one per line or one conversation per block: a new set (Prompt Sets) or more prompts (the set editor). */
import { useState } from 'react'
import { parsePasted } from '../lib/paste'
import { Button, Dialog, ErrorBox, Field, Input, Select, Textarea, useGuardedClose } from './ui'

const PLACEHOLDER = {
  lines: 'What is {{word}}?\nExplain {{word}} to a child.',
  blocks: 'Hi!\nWhat can you do?\n\nI need help with my order\nIt is order 123',
}

/**
 * ``defaultName``: also ask for a name (a new set). ``onSubmit`` gets the parsed prompts (one list of
 * turns each) and the name; an error it throws is shown in the dialog, which stays open.
 */
export function PastePromptsDialog({
  title,
  submitLabel,
  defaultName,
  onSubmit,
  onClose,
}: {
  title: string
  submitLabel: (count: number) => string
  defaultName?: string
  onSubmit: (prompts: string[][], name: string) => void | Promise<void>
  onClose: () => void
}) {
  const [name, setName] = useState(defaultName ?? '')
  const [text, setText] = useState('')
  const [mode, setMode] = useState<'lines' | 'blocks'>('lines')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const prompts = parsePasted(text, mode)
  const dirty = !!text.trim()
  const requestClose = useGuardedClose((open) => !open && onClose(), dirty)
  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      await onSubmit(prompts, name.trim() || (defaultName ?? ''))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      dirty={dirty}
      title={title}
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={!prompts.length} loading={busy} onClick={() => void submit()}>
            {submitLabel(prompts.length)}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {defaultName !== undefined && (
          <Field label="Name">
            <Input name="set_name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
        )}
        <Field label="Format">
          <Select name="paste_format" value={mode} onChange={(e) => setMode(e.target.value as 'lines' | 'blocks')}>
            <option value="lines">One Prompt per Line</option>
            <option value="blocks">Conversations: Blank Line Between Prompts, One Turn per Line</option>
          </Select>
        </Field>
        <Field label="Prompts">
          <Textarea name="pasted_prompts" rows={defaultName !== undefined ? 10 : 12} value={text} onChange={(e) => setText(e.target.value)} data-autofocus placeholder={PLACEHOLDER[mode]} />
        </Field>
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}
