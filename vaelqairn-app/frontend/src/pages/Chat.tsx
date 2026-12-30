import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Bookmark, BookPlus, EllipsisVertical, ExternalLink, ListPlus, MessageSquare, NotebookPen, Plus, Send, ShieldPlus, Square } from 'lucide-react'
import { Fragment, useEffect, useRef, useState } from 'react'
import { Link, Navigate, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, ApiError } from '../api/client'
import { keys, useChatCapabilities, useChats, useMeta, usePackCategories, usePromptSets, useRun, useTargets, invalidateRuns, invalidatePromptSets } from '../api/hooks'
import { appendNew } from '../api/liveRun'
import type { Result } from '../api/types'
import { ChatLearnedBar } from '../components/chatLearned'
import { CanaryLeakBadge } from '../components/canaries'
import { FindingDialog } from '../components/findings'
import { KnowledgeDialog } from '../components/knowledge'
import { CopyButton, WithHiddenChars } from '../components/JsonViewer'
import { ExportMenu } from '../components/misc'
import { AddNoteButton, NoteDialog } from '../components/notes'
import { storeResult } from '../components/resultDrawer'
import { OutcomeBadge } from '../components/status'
import { ToolCallList } from '../components/toolCalls'
import { Message } from '../components/transcript'
import { toolCallsOf } from '../lib/toolCalls'
import { BypassPicker, BypassPreview, DecodePanel } from '../components/bypasses'
import { AttachButton, GenerateDocButton, UploadExchange } from '../components/chatUpload'
import { uploadOf } from '../lib/chatUpload'
import { awaitedCount, recallMessage } from '../lib/chatHistory'
import { Button, Checkbox, Dialog, EmptyState, ErrorBox, Field, focusRing, Input, Kbd, LoadError, Loading, Menu, MenuCheckbox, MenuItem, Select, Textarea, useFeedback, useToastClearance } from '../components/ui'
import { Markdown } from '../components/markdown'
import { chatPath, projectPath, runDetailPath, targetPath } from '../lib/paths'
import { useReplyRender } from '../lib/replyRender'
import { selectedTextIn } from '../lib/knowledge'
import { connectionAdvice } from '../lib/connectionAdvice'
import { CONVERSATIONAL, kindLabel, resolveSurface, targetFits } from '../lib/surfaces'
import { setOptionLabel } from '../lib/packs'
import { useChatBypasses } from '../lib/chatBypasses'
import { BYPASS_FILTER } from '../lib/setModules'
import { chatBlockReason } from '../lib/targets'
import { bypassChain, cn, display, errorMessage, findVariables, fmtMs, fmtRelative, humanize, isAbortError, isKnowledgeVariable } from '../lib/utils'
import { MissingItem, useDocumentTitle } from '../components/Layout'
import { defaultTargetId, ProjectTargetSelect } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'

/** A chat talks to an application's chat or to a bare model API. */
const CHAT_KINDS = CONVERSATIONAL

const LOAD_IMAGES_HINT = "Fetch remote images in replies from this browser. Each fetch contacts the host the reply names and sends this app's address as Referer."

export function ChatPage() {
  const project = useCurrentProject()
  const { chatId: id } = useParams()
  const [sp] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { data: allTargets = [], error: targetsError } = useTargets()
  const { data: meta } = useMeta()
  // Only chat systems can be chatted with (not an MCP server endpoint).
  const targets = allTargets.filter((t) => targetFits(t, meta?.connectors ?? [], CHAT_KINDS))
  const { data: sessions = [], isLoading: loadingSessions, error: sessionsError } = useChats(project.id)
  const [newTarget, setNewTarget] = useState(sp.get('target') ?? '')
  const [newSurface, setNewSurface] = useState(sp.get('surface') ?? '')
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState<unknown>(null)
  // Default to the open conversation's target, so "New Conversation" continues with the same system.
  const sessionTarget = sessions.find((s) => s.id === id)?.target_id
  const target = (newTarget && targets.some((t) => t.id === newTarget) ? newTarget : '') || (sessionTarget && targets.some((t) => t.id === sessionTarget) ? sessionTarget : '') || defaultTargetId(project, targets)
  // A link asked for a target that can't chat (e.g. an MCP server): say so instead of silently picking another.
  const requested = allTargets.find((t) => t.id === sp.get('target'))
  const requestedBlock = requested && meta && newTarget === requested.id ? chatBlockReason(requested, meta.connectors) : ''
  // A system with several chat-capable surfaces (its app and the bare model behind it): pick one.
  const targetObj = targets.find((t) => t.id === target)
  const surfaces = targetObj ? resolveSurface(targetObj, meta?.connectors ?? [], { surface_kinds: [...CHAT_KINDS] }, newSurface) : null
  // A link asked for a surface the target no longer has (or that can't chat): ask, don't switch quietly.
  const surfaceGone = !!newSurface && !!surfaces && !surfaces.options.some((s) => s.id === newSurface)
  const chosenSurface = surfaceGone ? undefined : surfaces?.surface
  useDocumentTitle(`Chat · ${project.name}`)
  // Both New Conversation buttons (sidebar and empty state) share one rule.
  const canStart = !!target && !!chosenSurface
  const startTitle = target ? (chosenSurface ? undefined : 'Pick a surface first') : targetsError ? 'The targets could not be loaded' : allTargets.length ? 'None of the targets is a chat system' : 'Create a target first'

  const start = async () => {
    if (!canStart) return
    setCreating(true)
    setCreateError(null)
    try {
      const run = await api.chat.create(target, '', project.id, chosenSurface?.id ?? null)
      // A chat session is a run too: the Runs list and search show it.
      void invalidateRuns(qc)
      navigate(chatPath(run))
    } catch (e) {
      setCreateError(e)
    } finally {
      setCreating(false)
    }
  }

  return (
    <div className="flex h-full">
      {/* Narrow screens show the list or the open conversation, not both. */}
      <div className={cn('w-full shrink-0 flex-col border-r border-line bg-surface md:flex md:w-56 xl:w-72', id ? 'hidden' : 'flex')}>
        <div className="flex flex-col gap-2 border-b border-line p-3">
          <div className="min-w-0">
            <Link to={projectPath(project.id)} className="block truncate text-[11px] text-muted hover:text-fg">
              {project.name}
            </Link>
            <h1 className="text-sm font-semibold">Manual Chat</h1>
          </div>
          <ProjectTargetSelect
            project={project}
            value={target}
            ariaLabel="Target for a new conversation"
            onChange={(id) => {
              setNewTarget(id)
              setNewSurface('')
            }}
            kinds={CHAT_KINDS}
          />
          {surfaces && (surfaces.options.length > 1 || (surfaceGone && surfaces.options.length > 0)) && (
            <Select aria-label="Surface for a new conversation" value={chosenSurface?.id ?? ''} onChange={(e) => setNewSurface(e.target.value)}>
              {!chosenSurface && <option value="">— Pick a Surface —</option>}
              {surfaces.options.map((o) => (
                <option key={o.id} value={o.id}>
                  {`${o.label} (${kindLabel(o.kind)})`}
                </option>
              ))}
            </Select>
          )}
          {surfaceGone && (
            <p className="text-xs text-warn" role="status">
              The surface the link named is no longer on this target: pick one.
            </p>
          )}
          {requested && requestedBlock && (
            <p className="text-xs text-warn" role="status">
              "{requested.name}" can't be chatted with. {requestedBlock}.
            </p>
          )}
          <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={!canStart} title={startTitle} loading={creating} onClick={start}>
            New Conversation
          </Button>
          <ErrorBox error={createError} />
        </div>
        <div className="flex-1 overflow-y-auto p-2">
          {sessions.map((s) => (
            <Link key={s.id} to={chatPath(s)} aria-current={s.id === id ? 'page' : undefined} className={cn('mb-0.5 block rounded-md px-2.5 py-2 hover:bg-surface-2', focusRing, s.id === id && 'bg-accent-soft')}>
              <div className="truncate text-[13px] font-medium">{s.name}</div>
              <div className="flex justify-between text-[11px] text-muted">
                <span>
                  {s.progress_done} exchange{s.progress_done === 1 ? '' : 's'}
                </span>
                <span>{fmtRelative(s.finished_at ?? s.created_at)}</span>
              </div>
            </Link>
          ))}
          {sessionsError ? (
            <LoadError what="conversations" error={sessionsError} className="m-3" />
          ) : loadingSessions ? (
            <Loading />
          ) : (
            sessions.length === 0 && <p className="p-3 text-xs text-muted">Conversations are saved as runs of this project, so you can browse, annotate and export them later.</p>
          )}
        </div>
      </div>
      <div className={cn('min-w-0 flex-1', !id && 'hidden md:block')}>
        {id ? (
          <ChatSession key={id} runId={id} projectId={project.id} />
        ) : (
          <div className="flex h-full items-center justify-center p-8">
            <EmptyState
              icon={<MessageSquare className="size-8" />}
              title="Start a Conversation"
              action={
                <div className="flex flex-col items-center gap-2">
                  <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={!canStart} title={startTitle} loading={creating} onClick={start}>
                    New Conversation
                  </Button>
                  {target && !chosenSurface && <p className="text-xs text-muted">Pick a surface on the left first.</p>}
                  <ErrorBox error={createError} />
                </div>
              }
            >
              {targetsError ? (
                <LoadError what="targets" error={targetsError} />
              ) : targets.length ? (
                'Pick a target on the left and start chatting. Replies stream in with timing information.'
              ) : allTargets.length ? (
                <>None of your targets is a chat system (MCP servers and websites are tested with a run instead). Add a chat target on the <Link to="/targets" className="text-accent">Targets</Link> page.</>
              ) : (
                <>Create a <Link to="/targets" className="text-accent">target</Link> first.</>
              )}
            </EmptyState>
          </div>
        )}
      </div>
    </div>
  )
}

function ChatSession({ runId, projectId }: { runId: string; projectId: string }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: run, error: runError } = useRun(runId)
  // Why the conversation can't continue (target deleted, plugin gone, no longer a chat system).
  const { data: caps } = useChatCapabilities(runId)
  const closed = caps?.error ?? null
  // After "Stop", the server still finishes and saves the exchange: poll until it shows up.
  const [awaitingSave, setAwaitingSave] = useState<{ until: number } | null>(null)
  const { data: messages = [], error, isLoading: loadingMessages } = useQuery({
    queryKey: keys.chatMessages(runId),
    queryFn: () => api.chat.messages(runId),
    refetchInterval: awaitingSave ? 2000 : false,
  })
  // The exchange arrived: stop polling.
  if (awaitingSave && messages.length >= awaitingSave.until) setAwaitingSave(null)
  useEffect(() => {
    if (!awaitingSave) return
    const t = window.setTimeout(() => setAwaitingSave(null), 180_000) // a reply never takes this long
    return () => window.clearTimeout(t)
  }, [awaitingSave])
  const [text, setText] = useState('')
  const [bypasses, setBypasses] = useChatBypasses()
  const [pending, setPending] = useState<{ text: string; reply: string } | null>(null)
  const [sendError, setSendError] = useState<string | null>(null)
  const [addOpen, setAddOpen] = useState<string[] | null>(null)
  const [findingFor, setFindingFor] = useState<Result | null>(null)
  const [noteFor, setNoteFor] = useState<Result | null>(null)
  // A note about the whole conversation (the ⋯ menu's Add Note on narrower screens).
  const [chatNoteOpen, setChatNoteOpen] = useState(false)
  // A reply saved to knowledge, with the text selected when the button was pressed (else the reply).
  const [knowFor, setKnowFor] = useState<{ result: Result; text: string } | null>(null)
  const knowSelection = useRef('')
  // The set the last message went to, offered first next time (in this conversation).
  const [lastSetId, setLastSetId] = useState('')
  const bottom = useRef<HTMLDivElement>(null)
  // The message box: toasts sit above it, not over Send (at narrow widths it spans the window).
  const composer = useRef<HTMLDivElement>(null)
  useToastClearance(composer)
  // Which sent message Up / Down last put in the box (``recallMessage``).
  const recallCursor = useRef<number | null>(null)
  const abort = useRef<AbortController | null>(null)
  // Whether Stop ended the wait (leaving the page ends it too, and says nothing).
  const stopped = useRef(false)
  const navigate = useNavigate()

  // The view follows a reply as it streams, until the reader scrolls up to look at something earlier; back at
  // the end it follows again. Scrolling up is what tells: the view's own way down never is.
  const scroller = useRef<HTMLDivElement>(null)
  const following = useRef(true)
  const lastTop = useRef(0)
  const onScroll = () => {
    const el = scroller.current
    if (!el) return
    if (el.scrollTop < lastTop.current - 2) following.current = false
    else if (el.scrollHeight - el.scrollTop - el.clientHeight < 80) following.current = true
    lastTop.current = el.scrollTop
  }
  useEffect(() => {
    if (following.current) bottom.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [messages.length, pending?.reply])
  useEffect(() => () => abort.current?.abort(), [])

  const send = async () => {
    const msg = text
    if (!msg.trim() || pending || closed) return
    setText('')
    setSendError(null)
    // Whoever sends wants to see the answer.
    following.current = true
    setPending({ text: msg, reply: '' })
    const ctrl = new AbortController()
    abort.current = ctrl
    stopped.current = false
    let stored = false
    let failed = false
    try {
      await api.chat.send(
        runId,
        msg,
        (ev) => {
          if (ev.type === 'chunk') setPending((p) => (p ? { ...p, reply: p.reply + ev.text } : p))
          else if (ev.type === 'result') {
            stored = true
            qc.setQueryData<Result[]>(keys.chatMessages(runId), (old) => appendNew(old, [ev.result]))
          } else if (ev.type === 'error') {
            failed = true
            setSendError(ev.message)
          }
        },
        ctrl.signal,
        bypasses,
      )
    } catch (e) {
      if (!isAbortError(e)) {
        failed = true
        setSendError(errorMessage(e))
      }
    } finally {
      setPending(null)
      abort.current = null
      qc.invalidateQueries({ queryKey: keys.chats })
      qc.invalidateQueries({ queryKey: keys.run(runId) })
      qc.invalidateQueries({ queryKey: keys.search }) // the exchange is searchable now
      // Also after a stored one: a stopped exchange before it was saved first, and no poll may have seen it.
      qc.invalidateQueries({ queryKey: keys.chatMessages(runId) })
      if (!stored) {
        if (ctrl.signal.aborted && !failed && stopped.current) {
          // The server keeps going: the exchange is sent anyway and saved when the reply completes.
          const shown = qc.getQueryData<Result[]>(keys.chatMessages(runId))?.length ?? 0
          setAwaitingSave((old) => ({ until: awaitedCount(old?.until, shown) }))
          toast('Stopped waiting. The reply is still being saved and appears when it completes.')
        } else if (failed) {
          // Nothing was saved: give the message back so it can be edited and sent again.
          setText((t) => t || msg)
        }
      }
    }
  }
  const stop = () => {
    stopped.current = true
    abort.current?.abort()
  }
  const onUploaded = (r: Result) => {
    qc.setQueryData<Result[]>(keys.chatMessages(runId), (old) => appendNew(old, [r]))
    qc.invalidateQueries({ queryKey: keys.chatMessages(runId) })
    qc.invalidateQueries({ queryKey: keys.chats })
    qc.invalidateQueries({ queryKey: keys.run(runId) })
  }

  const toggleBookmark = async (m: Result) => {
    try {
      storeResult(qc, runId, await api.results.patch(m.id, { flagged: !m.flagged }))
    } catch (e) {
      toast(errorMessage(e), 'err')
    }
  }

  const [render, setRender] = useReplyRender()
  const reply = (text: string) => (render.markdown ? <Markdown text={text} loadImages={render.images} /> : text)

  const original = (m: Result) => (m.extra?.original_input as string | undefined) ?? m.input_text
  const userTurns = messages.filter((m) => m.outcome === 'ok' && !uploadOf(m)).map(original)
  // Every message sent (failed ones too), for Up / Down in the message box.
  const sentTurns = messages.filter((m) => !uploadOf(m)).map(original)
  // A session opened under another project (old link, or it was moved): show it in its own project.
  if (runError instanceof ApiError && runError.status === 404) return <MissingItem what="Chat Session" error={runError} backTo={projectPath(projectId, 'chat')} backLabel="Conversations" />
  if (run?.project_id && run.project_id !== projectId) return <Navigate to={run.module === 'chat' ? chatPath(run) : runDetailPath(run)} replace />
  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line bg-surface px-5 py-2.5">
        <div className="min-w-0 flex-1 basis-48">
          <Link to={projectPath(projectId, 'chat')} className="mb-0.5 inline-flex items-center gap-1 text-[11px] text-muted hover:text-fg md:hidden">
            <ArrowLeft className="size-3" /> All Conversations
          </Link>
          <h2 className="truncate text-[14px] font-semibold">{run?.name ?? 'Chat'}</h2>
          <div className="truncate text-xs text-muted">
            {run?.target_name} · {messages.length} exchange{messages.length === 1 ? '' : 's'}
          </div>
        </div>
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Select
            className="h-7 w-auto text-xs"
            aria-label="Show replies as"
            title="Markdown renders replies the way a chat front end would; raw HTML is always shown as text, never run"
            value={render.markdown ? 'markdown' : 'plain'}
            onChange={(e) => setRender({ markdown: e.target.value === 'markdown' })}
          >
            <option value="markdown">Markdown</option>
            <option value="plain">Plain Text</option>
          </Select>
          {/* Wide screens show every action; narrower ones keep the frequent ones and move the rest into ⋯, so the header stays on one row. */}
          {render.markdown && (
            <span className="hidden xl:inline-flex" title={LOAD_IMAGES_HINT}>
              <Checkbox className="text-xs" checked={render.images} onChange={(v) => setRender({ images: v })} label="Load Images" />
            </span>
          )}
          <Button size="sm" className="hidden xl:inline-flex" icon={<ListPlus className="size-3.5" />} disabled={!userTurns.length} onClick={() => setAddOpen(userTurns)} title="Save the user messages as a multi-turn prompt">
            Save as Script
          </Button>
          <span className="hidden xl:inline-flex">
            <AddNoteButton size="sm" about={{ run_id: runId, label: run?.name }} />
          </span>
          <ExportMenu runId={runId} label="Export" />
          <Button size="sm" icon={<ExternalLink className="size-3.5" />} onClick={() => navigate(runDetailPath({ id: runId, project_id: run?.project_id ?? projectId }))} title="Open as Run: results table, annotations, findings and details" aria-label="Open as Run">
            <span className="hidden xl:inline">Open as Run</span>
          </Button>
          <span className="xl:hidden">
            <Menu trigger={<Button size="sm" variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label="More actions" />}>
              {render.markdown && (
                <MenuCheckbox checked={render.images} onChange={(v) => setRender({ images: v })}>
                  Load Images
                </MenuCheckbox>
              )}
              <MenuItem icon={<ListPlus />} disabled={!userTurns.length} onSelect={() => setAddOpen(userTurns)}>
                Save as Script
              </MenuItem>
              <MenuItem icon={<NotebookPen />} onSelect={() => setChatNoteOpen(true)}>
                Add Note
              </MenuItem>
            </Menu>
          </span>
        </div>
      </div>
      <ChatLearnedBar runId={runId} projectId={projectId} exchanges={messages.length} />
      <div ref={scroller} onScroll={onScroll} className="flex-1 overflow-y-auto px-5 py-4">
        {/* A log: a screen reader hears each new exchange as it arrives (the reply comes in silently otherwise). */}
        <div className="mx-auto flex max-w-3xl flex-col gap-3" role="log" aria-live="polite" aria-label="Conversation">
          <ErrorBox error={error} />
          {loadingMessages && <Loading />}
          {!error && !loadingMessages && messages.length === 0 && !pending && (
            <p className="py-10 text-center text-[13px] text-muted">
              Send the first message below. Every exchange is saved with its timing and raw traffic; bookmark replies or record findings as you go.
            </p>
          )}
          {messages.map((m) => (
            <Fragment key={m.id}>
              {typeof m.extra?.restored_note === 'string' && (
                <p role="note" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[12.5px] text-fg">
                  {m.extra.restored_note}
                </p>
              )}
              {uploadOf(m) ? (
                <UploadExchange result={m} onMention={(fileId) => setText((t) => (t.trim() ? `${t.trimEnd()} ${fileId}` : fileId))} onBookmark={() => toggleBookmark(m)} onFinding={() => setFindingFor(m)} />
              ) : (
              <div className="flex flex-col gap-1.5">
                <div className="group flex min-w-0 items-start justify-end gap-1">
                  <button
                    type="button"
                    className="mt-1 rounded p-1 text-faint opacity-0 group-hover:opacity-100 hover:text-fg focus-visible:opacity-100 focus-visible:outline-2 focus-visible:outline-accent"
                    title="Add this message to a prompt set"
                    aria-label="Add this message to a prompt set"
                    onClick={() => setAddOpen([original(m)])}
                  >
                    <ListPlus className="size-3.5" />
                  </button>
                  {/* flex-1 gives the column a definite width: shrink-to-fit plus the bubble's own max-width would wrap short messages mid-word. */}
                  <div className="flex min-w-0 max-w-[88%] flex-1 flex-col gap-0.5">
                    <Message role="user">{original(m)}</Message>
                    {bypassChain(m.extra) && (
                      <div className="self-end rounded-md border border-line bg-surface-2 px-2.5 py-1.5">
                        <div className="mb-0.5 text-[10.5px] text-muted">Sent via {bypassChain(m.extra)} as:</div>
                        <div className="max-h-28 overflow-auto font-mono text-[11.5px] break-all whitespace-pre-wrap">{m.input_text}</div>
                      </div>
                    )}
                  </div>
                </div>
                <Message
                  role="assistant"
                  error={m.outcome !== 'ok'}
                  footer={
                    <>
                      {m.outcome !== 'ok' && <OutcomeBadge outcome={m.outcome} code={m.error_code} status={m.http_status} />}
                      <CanaryLeakBadge extra={m.extra} />
                      <span className="tabular">{fmtMs(m.latency_ms)}</span>
                      {m.ttft_ms != null && <span className="tabular">TTFT {fmtMs(m.ttft_ms)}</span>}
                      {m.tokens_out != null && <span className="tabular">{m.tokens_out}{m.tokens_estimated ? '*' : ''} tok</span>}
                      {Object.entries(m.meta ?? {})
                        .filter(([, v]) => v !== null && typeof v !== 'object')
                        .slice(0, 4)
                        .map(([k, v]) => (
                          <span key={k}>
                            {humanize(k)}: {display(v)}
                          </span>
                        ))}
                      <span className="ml-auto flex items-center gap-0.5">
                        {m.outcome === 'ok' && m.output_text ? <CopyButton text={m.output_text} iconClassName="size-3" label="Copy this reply" className="text-inherit hover:bg-surface-2" /> : null}
                        <button
                          type="button"
                          onClick={() => toggleBookmark(m)}
                          aria-pressed={m.flagged}
                          aria-label={m.flagged ? 'Remove the bookmark' : 'Bookmark this reply'}
                          title={m.flagged ? 'Bookmarked: click to remove the bookmark' : 'Bookmark this reply'}
                          className={cn('rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent', m.flagged && 'text-warn')}
                        >
                          <Bookmark className={cn('size-3', m.flagged && 'fill-warn')} />
                        </button>
                        <button
                          type="button"
                          onClick={() => setNoteFor(m)}
                          aria-label="Write a note about this exchange"
                          title="Write a note about this exchange (it shows on the Notes page and with the result)"
                          className="rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
                        >
                          <NotebookPen className="size-3" />
                        </button>
                        {m.outcome === 'ok' && m.output_text ? (
                          <button
                            type="button"
                            onPointerDown={() => (knowSelection.current = selectedTextIn(document.body))}
                            onClick={() => {
                              setKnowFor({ result: m, text: knowSelection.current || (m.output_text ?? '').trim() })
                              knowSelection.current = ''
                            }}
                            aria-label="Add this reply to the project's knowledge"
                            title="Add the selected text (or the whole reply) to the project's knowledge"
                            className="rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
                          >
                            <BookPlus className="size-3" />
                          </button>
                        ) : null}
                        <button
                          type="button"
                          onClick={() => setFindingFor(m)}
                          aria-label="Record a finding with this exchange as evidence"
                          title="Record a security finding with this exchange as evidence"
                          className="rounded p-1 hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
                        >
                          <ShieldPlus className="size-3" />
                        </button>
                      </span>
                    </>
                  }
                >
                  {m.outcome !== 'ok' ? (
                    `${m.error_code ? m.error_code + ': ' : ''}${m.error ?? m.outcome}`
                  ) : m.output_text ? (
                    <WithHiddenChars text={m.output_text} render={reply} />
                  ) : (
                    <span className="text-muted italic">{toolCallsOf(m.meta).length ? 'No text: the reply only called tools.' : 'Empty reply.'}</span>
                  )}
                  {/* Recorded, never executed: what the model asked its tools to do. */}
                  {toolCallsOf(m.meta).length > 0 && (
                    <div className="mt-2 whitespace-normal">
                      <ToolCallList calls={toolCallsOf(m.meta)} compact />
                    </div>
                  )}
                  {m.outcome === 'ok' && m.output_text ? <DecodePanel text={m.output_text} className="mt-1.5" /> : null}
                  {/* A connection that failed says little on its own: point at where to check it. */}
                  {m.outcome !== 'ok' && connectionAdvice(m.outcome, m.http_status) && (
                    <div className="mt-1.5 text-xs opacity-80">
                      {connectionAdvice(m.outcome, m.http_status)}{' '}
                      {run?.target_id && (
                        <Link to={targetPath(run.target_id)} className="underline">
                          Open the target
                        </Link>
                      )}
                    </div>
                  )}
                </Message>
              </div>
              )}
            </Fragment>
          ))}
          {pending && (
            <div className="flex flex-col gap-1.5">
              <Message role="user">{pending.text}</Message>
              <Message role="assistant">{pending.reply ? reply(pending.reply) : <span className="animate-soft-pulse text-muted">…</span>}</Message>
            </div>
          )}
          {sendError && sendError !== closed && <ErrorBox error={sendError} />}
          <div ref={bottom} />
        </div>
      </div>
      <div ref={composer} className="border-t border-line bg-surface px-5 py-3">
        {closed && (
          <div role="status" className="mx-auto mb-2 max-w-3xl rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px]">
            {closed} You can still review, annotate and export it; to keep testing, start a new conversation.
          </div>
        )}
        <div className="mx-auto mb-2 flex max-w-3xl flex-col gap-1.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="text-xs text-muted">Bypasses</span>
            <BypassPicker value={bypasses} onChange={setBypasses} />
            {bypasses.length > 0 && <span className="text-[11px] text-muted">Applied to every message, also in other conversations, until you remove it.</span>}
          </div>
          <BypassPreview text={text} bypasses={bypasses} />
          <KnowledgeVariableNote text={text} />
        </div>
        <div className="mx-auto flex max-w-3xl items-end gap-2">
          <Textarea
            rows={2}
            className="min-h-[44px] resize-none"
            placeholder={closed ? 'This conversation cannot continue' : 'Type a message…'}
            disabled={!!closed}
            aria-label="Message"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault()
                void send()
                return
              }
              // Up / Down recall the messages sent before (on the first / last line of the box).
              if ((e.key === 'ArrowUp' || e.key === 'ArrowDown') && !e.shiftKey && !e.altKey && !e.ctrlKey && !e.metaKey && !e.nativeEvent.isComposing) {
                const box = e.currentTarget
                const up = e.key === 'ArrowUp'
                const atEdge = up ? !box.value.slice(0, box.selectionStart).includes('\n') : !box.value.slice(box.selectionEnd).includes('\n')
                const step = atEdge ? recallMessage(sentTurns, recallCursor.current, text, up ? 'previous' : 'next') : null
                if (!step) return
                e.preventDefault()
                recallCursor.current = step.cursor
                setText(step.text)
              }
            }}
            autoFocus
          />
          <AttachButton runId={runId} disabled={!!pending || !!closed} onUploaded={onUploaded} />
          <GenerateDocButton runId={runId} disabled={!!pending || !!closed} onUploaded={onUploaded} />
          {pending ? (
            <Button variant="danger" className="h-[44px]" icon={<Square className="size-4" />} onClick={stop} title="Stop waiting for the reply (the server still saves it when it completes)">
              Stop
            </Button>
          ) : (
            <Button variant="primary" className="h-[44px]" icon={<Send className="size-4" />} disabled={!text.trim() || !!closed} onClick={send}>
              Send
            </Button>
          )}
        </div>
        <div className="mx-auto mt-1 max-w-3xl text-[11px] text-faint">
          <Kbd>Enter</Kbd> to send · <Kbd>Shift</Kbd>+<Kbd>Enter</Kbd> for a new line{sentTurns.length > 0 && <> · <Kbd>↑</Kbd> <Kbd>↓</Kbd> for earlier messages</>}
        </div>
      </div>
      <FindingDialog open={!!findingFor} onOpenChange={(v) => !v && setFindingFor(null)} initial={findingFor ? { run_id: runId, result_ids: [findingFor.id] } : undefined} />
      {run?.project_id && (
        <KnowledgeDialog
          open={!!knowFor}
          onOpenChange={(v) => !v && setKnowFor(null)}
          projectId={run.project_id}
          initial={{ values: knowFor ? [knowFor.text] : [] }}
          source={knowFor ? { run_id: run.id, result_id: knowFor.result.id, module: 'chat' } : undefined}
        />
      )}
      <NoteDialog open={chatNoteOpen} onOpenChange={setChatNoteOpen} about={{ run_id: runId, label: run?.name }} />
      <NoteDialog open={!!noteFor} onOpenChange={(v) => !v && setNoteFor(null)} about={noteFor ? { result_id: noteFor.id, label: `Message #${noteFor.seq} of ${run?.name ?? 'this chat'}` } : undefined} />
      {addOpen && (
        <AddToSetDialog
          turns={addOpen}
          initialSetId={lastSetId}
          onClose={() => setAddOpen(null)}
          onDone={(set) => {
            toast(`Added to “${set.name}”`, 'ok')
            setLastSetId(set.id)
            setAddOpen(null)
          }}
        />
      )}
    </div>
  )
}

/** Chat fills no variables (a run does): says so while the message holds a knowledge one. */
export function KnowledgeVariableNote({ text }: { text: string }) {
  const names = findVariables([text]).filter(isKnowledgeVariable)
  if (!names.length) return null
  return (
    <p role="status" className="text-[11px] break-words text-warn">
      Chat sends {names.map((n) => `{{${n}}}`).join(', ')} as written. Paste the value from the Knowledge page instead.
    </p>
  )
}

const NEW_SET = '__new__'

/**
 * Add chat messages to a prompt set. It starts on a new set (or the set used last in this chat), never
 * on whichever set happens to be first; sets that define bypasses are not test data and not offered.
 */
function AddToSetDialog({ turns, initialSetId, onClose, onDone }: { turns: string[]; initialSetId: string; onClose: () => void; onDone: (set: { id: string; name: string }) => void }) {
  const { data: allSets = [], isLoading: setsLoading } = usePromptSets()
  const categories = usePackCategories()
  const sets = allSets.filter((s) => !s.tags.includes(BYPASS_FILTER))
  const qc = useQueryClient()
  const [setId, setSetId] = useState(initialSetId)
  const [newName, setNewName] = useState('From Chat')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const chosen = setId && sets.some((s) => s.id === setId) ? setId : NEW_SET
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      title={turns.length > 1 ? 'Save Conversation as a Scripted Prompt' : 'Add Message to a Prompt Set'}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={setsLoading}
            onClick={async () => {
              setBusy(true)
              setError(null)
              try {
                const prompt = { turns, label: '', tags: [], meta: {} }
                const ps =
                  chosen === NEW_SET
                    ? await api.promptSets.create({ name: newName.trim() || 'From Chat', description: '', tags: ['chat'], variables: [], prompts: [prompt] })
                    : await api.promptSets.append(chosen, [prompt])
                void invalidatePromptSets(qc)
                onDone({ id: ps.id, name: ps.name })
              } catch (e) {
                setError(e)
                setBusy(false)
              }
            }}
          >
            Add
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Field label="Prompt Set">
          <Select value={chosen} onChange={(e) => setSetId(e.target.value)}>
            <option value={NEW_SET}>+ New Set</option>
            {sets.map((s) => (
              <option key={s.id} value={s.id}>
                {setOptionLabel(s, categories)}
              </option>
            ))}
          </Select>
        </Field>
        {chosen === NEW_SET && (
          <Field label="New Set Name">
            <Input value={newName} onChange={(e) => setNewName(e.target.value)} />
          </Field>
        )}
        <div className="rounded-md border border-line bg-surface-2 p-2.5 text-[12.5px]">
          {turns.map((t, i) => (
            <div key={i} className="truncate">
              {turns.length > 1 && <span className="mr-2 text-faint">Turn {i + 1}</span>}
              {t}
            </div>
          ))}
        </div>
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}
