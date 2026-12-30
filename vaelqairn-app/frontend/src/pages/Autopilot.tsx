import { useAutopilotSessions } from '../api/hooks'
import { SessionRow } from '../components/autopilot/SessionRow'
import { StartForm } from '../components/autopilot/StartForm'
import { Crumbs, Page } from '../components/Layout'
import { useCurrentProject } from '../components/projectScope'
import { Card, LoadError, Loading, Spinner } from '../components/ui'
import { sessionActive } from '../lib/autopilot'
import { projectPath } from '../lib/paths'

/** Start an Autopilot session, or open an earlier one. */
export function AutopilotPage() {
  const project = useCurrentProject()
  const { data: sessions, error } = useAutopilotSessions(project.id)
  const active = sessions?.find(sessionActive)
  return (
    <Page
      title="Autopilot"
      docTitle={`Autopilot · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Autopilot' }]} />}
      subtitle="An agent assesses a web application or your targets by itself. You watch every step, and confirm what it found."
    >
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
        {/* Waits for the list: the form starts with what the last session was about. */}
        {sessions || error ? <StartForm key={project.id} project={project} earlier={sessions?.map((s) => s.settings)} blocked={active ? `“${active.name}” is still at work. One session runs at a time.` : undefined} /> : <Loading />}
        <Card title="Sessions" bodyClassName="p-0" className="self-start">
          {error ? (
            <LoadError what="sessions" error={error} className="m-4" />
          ) : !sessions ? (
            <div className="p-4">
              <Spinner />
            </div>
          ) : sessions.length === 0 ? (
            <p className="p-4 text-[13px] text-muted">No sessions yet. Each one stays here as a record of what was tested and why.</p>
          ) : (
            sessions.map((s) => <SessionRow key={s.id} session={s} />)
          )}
        </Card>
      </div>
    </Page>
  )
}
