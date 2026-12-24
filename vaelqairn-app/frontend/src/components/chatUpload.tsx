/**
 * File uploads in Manual Chat: the attach button, and how an upload shows in the transcript (a file
 * card on your side, the id the target gave it on the target's side).
 */
import { AtSign, Bookmark, FileText, FlaskConical, Paperclip, ShieldPlus } from 'lucide-react'
import { useRef, useState } from 'react'
import { api } from '../api/client'
import { useChatCapabilities, useMeta } from '../api/hooks'
import type { Result } from '../api/types'
import { fmtBytes, uploadDetails, uploadOf } from '../lib/chatUpload'
import { cn, errorMessage, fmtMs, humanize } from '../lib/utils'
import { Bubble } from '../modules/conversation'
import { CanaryLeakBadge } from './canaries'
import { DocumentGeneratorDialog } from './documentGenerator'
import { OutcomeBadge } from './status'
import { Button, useFeedback } from './ui'

/**
 * Uploads one file through the chat session: the saved exchange goes to ``onUploaded`` (a failed upload
 * is saved too), and a failure says so in a toast.
 */
function useChatUpload(runId: string, onUploaded: (r: Result) => void) {
  const { toast } = useFeedback()
  return async (file: File) => {
    try {
      const r = await api.chat.upload(runId, file)
      onUploaded(r)
      if (r.outcome !== 'ok') toast(`Upload of ${file.name} failed: ${r.error ?? r.outcome}`, 'err')
    } catch (e) {
      toast(`Upload of ${file.name} failed: ${errorMessage(e)}`, 'err')
    }
  }
}

/** The paperclip next to Send: uploads one file through the chat session (saved like a message). */
export function AttachButton({ runId, disabled, onUploaded }: { runId: string; disabled?: boolean; onUploaded: (r: Result) => void }) {
  const { data: caps } = useChatCapabilities(runId)
  const { data: meta } = useMeta()
  const { toast } = useFeedback()
  const input = useRef<HTMLInputElement>(null)
  const uploaders = (meta?.connectors ?? []).filter((c) => c.supports_upload).map((c) => c.display_name)
  const [busy, setBusy] = useState(false)
  const supported = !!caps?.upload
  const send = useChatUpload(runId, onUploaded)

  const upload = async (file: File) => {
    setBusy(true)
    try {
      await send(file)
    } finally {
      setBusy(false)
      if (input.current) input.current.value = ''
    }
  }

  return (
    <>
      <input ref={input} type="file" name="chat-upload" accept={caps?.accepts?.join(',')} className="hidden" aria-hidden tabIndex={-1} onChange={(e) => e.target.files?.[0] && void upload(e.target.files[0])} />
      <Button
        variant="secondary"
        icon={<Paperclip className="size-4" />}
        aria-label="Attach file"
        loading={busy}
        // Not disabled when the target can't upload: a click (or Enter) explains why, which a disabled button can't.
        disabled={disabled || !caps}
        aria-disabled={!supported || undefined}
        className={cn('h-[44px]', caps && !supported && 'opacity-50')}
        title={supported ? 'Upload a file to the target; the next message can refer to the id it gets' : 'This target has no file upload configured'}
        onClick={() =>
          supported
            ? input.current?.click()
            : toast(
                uploaders.length
                  ? `This target has no file upload configured. Connectors that can upload: ${uploaders.join(', ')}; set it up in the target's configuration on the Targets page.`
                  : 'This target has no file upload configured, and no installed connector supports uploads.',
                'neutral',
              )
        }
      />
    </>
  )
}

/**
 * Opens the poisoned-document generator; a crafted document is attached to the chat like any upload.
 * Always available: without upload on the target, the document can still be downloaded and used by hand.
 */
export function GenerateDocButton({ runId, disabled, onUploaded }: { runId: string; disabled?: boolean; onUploaded: (r: Result) => void }) {
  const { data: caps } = useChatCapabilities(runId)
  const [open, setOpen] = useState(false)
  const supported = !!caps?.upload
  const attach = useChatUpload(runId, onUploaded)

  return (
    <>
      <Button
        variant="secondary"
        className="h-[44px]"
        icon={<FlaskConical className="size-4" />}
        aria-label="Generate a poisoned document"
        disabled={disabled}
        title={supported ? 'Craft a document with a hidden instruction, then download it or attach it' : 'Craft a document with a hidden instruction and download it (this target has no file upload to attach it)'}
        onClick={() => setOpen(true)}
      />
      <DocumentGeneratorDialog
        open={open}
        onOpenChange={setOpen}
        onAttach={supported ? attach : undefined}
        accepts={caps?.accepts}
        attachNote={caps && !supported ? 'This target has no file upload configured: download the document and upload it by hand.' : undefined}
      />
    </>
  )
}

/** An upload in the transcript. ``onMention`` puts the file's id into the message box. */
export function UploadExchange({ result: m, onMention, onBookmark, onFinding }: { result: Result; onMention: (id: string) => void; onBookmark: () => void; onFinding: () => void }) {
  const u = uploadOf(m)
  if (!u) return null
  // A model API has no upload: the file only travels with the next message.
  const inline = u.inline === true
  const details = uploadDetails(u).filter(([k]) => k !== 'inline')
  const fileId = u.id
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex justify-end">
        <div className="flex max-w-[88%] min-w-0 items-center gap-2 rounded-xl rounded-br-sm bg-accent-soft px-3 py-2 text-[13px]" title={u.sha256 ? `SHA-256 ${u.sha256}` : undefined}>
          <FileText className="size-4 shrink-0 text-accent" />
          <span className="min-w-0 truncate font-medium">{u.filename}</span>
          <span className="shrink-0 text-xs text-muted">
            {fmtBytes(u.size)}
            {u.content_type ? ` · ${u.content_type}` : ''}
          </span>
        </div>
      </div>
      <Bubble
        role="assistant"
        error={m.outcome !== 'ok'}
        footer={
          <>
            {m.outcome !== 'ok' && <OutcomeBadge outcome={m.outcome} code={m.error_code} status={m.http_status} />}
            <CanaryLeakBadge extra={m.extra} />
            {!inline && <span className="tabular">{fmtMs(m.latency_ms)}</span>}
            {details.slice(0, 4).map(([k, v]) => (
              <span key={k}>
                {humanize(k)}: {v}
              </span>
            ))}
            <span className="ml-auto flex items-center gap-0.5">
              <button
                type="button"
                onClick={onBookmark}
                aria-pressed={m.flagged}
                aria-label={m.flagged ? 'Remove the bookmark' : 'Bookmark this upload'}
                title={m.flagged ? 'Bookmarked: click to remove the bookmark' : 'Bookmark this upload'}
                className={cn('rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent', m.flagged && 'text-warn')}
              >
                <Bookmark className={cn('size-3', m.flagged && 'fill-warn')} />
              </button>
              <button
                type="button"
                onClick={onFinding}
                aria-label="Record a finding with this upload as evidence"
                title="Record a security finding with this upload as evidence"
                className="rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
              >
                <ShieldPlus className="size-3" />
              </button>
            </span>
          </>
        }
      >
        {m.outcome === 'ok' ? (
          inline ? (
            <span>Attached. It is sent with your next message and stays in the history.</span>
          ) : u.id ? (
            <span className="flex flex-wrap items-center gap-2">
              <span>
                Uploaded as <code className="rounded bg-surface-2 px-1 font-mono text-[12px]">{u.id}</code>
              </span>
              <Button size="xs" variant="ghost" icon={<AtSign className="size-3" />} onClick={() => fileId && onMention(fileId)} title="Add the id to your message, so the target can find the file">
                Mention in Message
              </Button>
            </span>
          ) : (
            <span className="text-muted">Uploaded; the target returned no id.</span>
          )
        ) : (
          `${m.error_code ? m.error_code + ': ' : ''}${m.error ?? m.outcome}`
        )}
      </Bubble>
    </div>
  )
}
