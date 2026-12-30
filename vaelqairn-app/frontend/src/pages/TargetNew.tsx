/** Creating a target: how to start, then the import or the editor. */
import { useQueryClient } from '@tanstack/react-query'
import { Bot, BrainCircuit, FileJson, Globe, Handshake, MonitorPlay, Plug, Upload, type LucideIcon } from 'lucide-react'
import { Suspense, useRef } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { invalidateTargets, useMeta } from '../api/hooks'
import type { Target } from '../api/types'
import { ImportWizard } from '../components/target/import'
import { useJoinProject } from '../components/target/joinProject'
import { PracticeTargets } from '../components/target/PracticeTargets'
import { TargetEditor } from '../components/target/TargetEditor'
import { useTargetActions } from '../components/target/targetActions'
import { Crumbs, Page } from '../components/Layout'
import { useOpenInLastProject } from '../components/projectScope'
import { focusRing, Loading } from '../components/ui'
import { newTargetPath, projectPath, targetPath } from '../lib/paths'
import { cn } from '../lib/utils'

const tile = cn('flex h-full w-full items-start gap-3 rounded-lg border border-line bg-surface p-4 text-left transition-colors hover:border-accent/60 hover:bg-surface-2', focusRing)

function TileBody({ icon: Icon, title, children }: { icon: LucideIcon; title: string; children: string }) {
  return (
    <>
      <Icon className="mt-0.5 size-5 shrink-0 text-accent" aria-hidden="true" />
      <span>
        <span className="block text-[13.5px] font-semibold">{title}</span>
        <span className="mt-0.5 block text-[12.5px] leading-snug text-muted">{children}</span>
      </span>
    </>
  )
}

/** What is set up by hand (``kind``: its id in the editor's Add Surface menu): what each is for. */
const BY_HAND: { kind: string; icon: LucideIcon; title: string; text: string }[] = [
  { kind: 'model_api', icon: BrainCircuit, title: 'Model API', text: 'A bare model: OpenAI-compatible, Ollama or Anthropic. You need its address and a key.' },
  { kind: 'chat', icon: Bot, title: 'Chat API', text: "An application's own chat API, over HTTP or a WebSocket. You know its requests and set them up yourself." },
  { kind: 'a2a', icon: Handshake, title: 'A2A Agent', text: 'An agent that takes messages from other agents over the Agent2Agent protocol. You need its address.' },
  { kind: 'mcp', icon: Plug, title: 'MCP Server', text: 'Tools offered over the Model Context Protocol.' },
  { kind: 'website', icon: Globe, title: 'Website', text: 'A site and its APIs, mapped read-only.' },
]

export function TargetNewPage() {
  const [sp] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { data: meta } = useMeta()
  const { project, joined, query } = useJoinProject()
  const from = sp.get('from') ?? ''
  const crumbs = <Crumbs items={[{ label: 'Targets', to: '/targets' }, ...(from ? [{ label: 'New Target', to: newTargetPath('', query) }] : []), { label: from === 'import' ? 'Import' : from ? 'Set Up' : 'New Target' }]} />
  const created = (t: Target) => {
    void invalidateTargets(qc)
    void joined(t)
    navigate(targetPath(t.id))
  }
  const start = () => navigate(newTargetPath('', query))

  if (from === 'import')
    return (
      <Suspense fallback={<Loading />}>
        <ImportWizard layout="page" breadcrumb={crumbs} onClose={start} onCreated={created} />
      </Suspense>
    )
  if (from) {
    if (!meta) return <Loading /> // the editor starts from the connectors' defaults
    return <TargetEditor key={from} target={null} layout="page" breadcrumb={crumbs} startWith={from} onClose={start} onSaved={created} closeOnSave={false} />
  }
  return <Start query={query} crumbs={crumbs} projectName={project?.name} projectId={project?.id} onCreated={created} />
}

function Start({ query, crumbs, projectName, projectId, onCreated }: { query: string; crumbs: React.ReactNode; projectName?: string; projectId?: string; onCreated: (t: Target) => void }) {
  const file = useRef<HTMLInputElement>(null)
  const actions = useTargetActions('tested', onCreated)
  const openInProject = useOpenInLastProject()
  return (
    <Page title="New Target" breadcrumb={crumbs} subtitle="A target is one AI system you test. Pick what you have; everything can be changed later.">
      {projectId && (
        <p className="mb-4 text-[13px] text-muted">
          The target joins{' '}
          <Link to={projectPath(projectId)} className="text-accent hover:underline">
            {projectName}
          </Link>
          .
        </p>
      )}
      <div className="flex flex-col gap-6">
        <section aria-labelledby="learned">
          <h2 id="learned" className="mb-2 text-[13px] font-semibold">
            Let Vaelqairn Learn It
          </h2>
          <ul className="grid gap-3 md:grid-cols-2">
            <li>
              <Link to={newTargetPath('import', query)} className={tile}>
                <TileBody icon={FileJson} title="Import from the Browser">
                  A chat you can open in your browser. Give it a recording (HAR) or a copied request (cURL): how the chat works is read from it.
                </TileBody>
              </Link>
            </li>
            <li>
              <button type="button" className={tile} onClick={() => openInProject('autopilot')}>
                <TileBody icon={MonitorPlay} title="Only the Address">
                  Autopilot opens the web application in a browser, finds its assistant and connects it by itself.
                </TileBody>
              </button>
            </li>
          </ul>
        </section>
        <section aria-labelledby="by-hand">
          <h2 id="by-hand" className="mb-2 text-[13px] font-semibold">
            Set It Up Yourself
          </h2>
          <ul className="grid gap-3 md:grid-cols-2">
            {BY_HAND.map((b) => (
              <li key={b.kind}>
                <Link to={newTargetPath(b.kind, query)} className={tile}>
                  <TileBody icon={b.icon} title={b.title}>
                    {b.text}
                  </TileBody>
                </Link>
              </li>
            ))}
          </ul>
        </section>
        <section aria-labelledby="ready">
          <h2 id="ready" className="mb-2 text-[13px] font-semibold">
            Use a Ready One
          </h2>
          <div className="grid items-start gap-3 md:grid-cols-2">
            <button type="button" className={tile} onClick={() => file.current?.click()}>
              <TileBody icon={Upload} title="Target File">
                A JSON file that Export as JSON wrote, here or on another machine. It holds no secrets.
              </TileBody>
            </button>
            <PracticeTargets onAdded={onCreated} />
          </div>
          <input
            ref={file}
            type="file"
            accept=".json,application/json"
            className="hidden"
            aria-label="Target File"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = '' // the same file can be chosen again
              if (f) void actions.importFile(f)
            }}
          />
        </section>
      </div>
    </Page>
  )
}
