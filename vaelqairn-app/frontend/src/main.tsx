import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { lazy, StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, Navigate, RouterProvider } from 'react-router'
import { FeedbackProvider } from './components/ui'
import { Layout, NotFoundPage, RouteError } from './components/Layout'
import { ProjectLayout } from './components/projectScope'
import './index.css'

// Every page is its own chunk, loaded on first visit (the layout shows a spinner meanwhile), so the
// first load doesn't parse charts, editors and module views it doesn't need yet.
const AutopilotPage = lazy(() => import('./pages/Autopilot').then((m) => ({ default: m.AutopilotPage })))
const AutopilotSessionPage = lazy(() => import('./pages/AutopilotSession').then((m) => ({ default: m.AutopilotSessionPage })))
const BenchmarksPage = lazy(() => import('./pages/Benchmarks').then((m) => ({ default: m.BenchmarksPage })))
const BenchmarkEditorPage = lazy(() => import('./pages/Benchmarks').then((m) => ({ default: m.BenchmarkEditorPage })))
const BeaconPage = lazy(() => import('./pages/Beacon').then((m) => ({ default: m.BeaconPage })))
const ChatPage = lazy(() => import('./pages/Chat').then((m) => ({ default: m.ChatPage })))
const DocsPage = lazy(() => import('./pages/Docs').then((m) => ({ default: m.DocsPage })))
const ComparePage = lazy(() => import('./pages/Compare').then((m) => ({ default: m.ComparePage })))
const FindingsPage = lazy(() => import('./pages/Findings').then((m) => ({ default: m.FindingsPage })))
const NewRunPage = lazy(() => import('./pages/NewRun').then((m) => ({ default: m.NewRunPage })))
const KnowledgePage = lazy(() => import('./pages/Knowledge').then((m) => ({ default: m.KnowledgePage })))
const NotesPage = lazy(() => import('./pages/Notes').then((m) => ({ default: m.NotesPage })))
const ProjectOverviewPage = lazy(() => import('./pages/ProjectOverview').then((m) => ({ default: m.ProjectOverviewPage })))
const ProjectReportPage = lazy(() => import('./pages/ProjectReport').then((m) => ({ default: m.ProjectReportPage })))
const ProjectsHomePage = lazy(() => import('./pages/Projects').then((m) => ({ default: m.ProjectsHomePage })))
const PromptSetEditorPage = lazy(() => import('./pages/PromptSetEditor').then((m) => ({ default: m.PromptSetEditorPage })))
const PromptSetsPage = lazy(() => import('./pages/PromptSets').then((m) => ({ default: m.PromptSetsPage })))
const RunDetailPage = lazy(() => import('./pages/RunDetail').then((m) => ({ default: m.RunDetailPage })))
const RunsPage = lazy(() => import('./pages/Runs').then((m) => ({ default: m.RunsPage })))
const SettingsPage = lazy(() => import('./pages/Settings').then((m) => ({ default: m.SettingsPage })))
const HelperModelsPage = lazy(() => import('./pages/HelperModels').then((m) => ({ default: m.HelperModelsPage })))
const TargetDetailPage = lazy(() => import('./pages/TargetDetail').then((m) => ({ default: m.TargetDetailPage })))
const TargetEditPage = lazy(() => import('./pages/TargetDetail').then((m) => ({ default: m.TargetEditPage })))
const TargetNewPage = lazy(() => import('./pages/TargetNew').then((m) => ({ default: m.TargetNewPage })))
const TargetsPage = lazy(() => import('./pages/Targets').then((m) => ({ default: m.TargetsPage })))

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
})

const router = createBrowserRouter([
  {
    path: '/',
    // Inside the router so toasts and confirm dialogs may contain <Link>s.
    element: (
      <FeedbackProvider>
        <Layout />
      </FeedbackProvider>
    ),
    children: [
      {
        // A page that crashes renders the error inside the app shell, so the sidebar keeps working.
        errorElement: <RouteError />,
        children: [
          { index: true, element: <ProjectsHomePage /> },
          { path: 'projects', element: <Navigate to="/" replace /> },
          {
            // Everything happens inside a project.
            path: 'projects/:projectId',
            element: <ProjectLayout />,
            children: [
              { index: true, element: <ProjectOverviewPage /> },
              { path: 'new-run', element: <NewRunPage /> },
              { path: 'autopilot', element: <AutopilotPage /> },
              { path: 'autopilot/:sessionId', element: <AutopilotSessionPage /> },
              { path: 'runs', element: <RunsPage /> },
              { path: 'runs/:runId', element: <RunDetailPage /> },
              { path: 'chat', element: <ChatPage /> },
              { path: 'chat/:chatId', element: <ChatPage /> },
              { path: 'compare', element: <ComparePage /> },
              { path: 'findings', element: <FindingsPage /> },
              { path: 'knowledge', element: <KnowledgePage /> },
              { path: 'notes', element: <NotesPage /> },
              { path: 'report', element: <ProjectReportPage /> },
              { path: '*', element: <NotFoundPage /> },
            ],
          },
          // The shared library and app-wide pages.
          { path: 'targets', element: <TargetsPage /> },
          { path: 'targets/new', element: <TargetNewPage /> },
          { path: 'targets/:targetId', element: <TargetDetailPage /> },
          { path: 'targets/:targetId/edit', element: <TargetEditPage /> },
          { path: 'helper-models', element: <HelperModelsPage /> },
          { path: 'prompt-sets', element: <PromptSetsPage /> },
          { path: 'prompt-sets/:id', element: <PromptSetEditorPage /> },
          { path: 'benchmarks', element: <BenchmarksPage /> },
          { path: 'benchmarks/:id', element: <BenchmarkEditorPage /> },
          { path: 'beacon', element: <BeaconPage /> },
          { path: 'handbook/*', element: <DocsPage /> },
          { path: 'settings', element: <SettingsPage /> },
          { path: '*', element: <NotFoundPage /> },
        ],
      },
    ],
  },
])

const root = document.getElementById('root')
if (!root) throw new Error('index.html has no #root element')

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
)
