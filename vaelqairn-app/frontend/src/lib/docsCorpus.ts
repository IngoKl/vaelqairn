/**
 * The documentation, bundled into the UI: every Markdown page and image below ``docs/``. Import this
 * module only from the reader (``pages/Docs.tsx``), so that the text stays in the reader's own chunk.
 *
 * The docs are built in at ``npm run build``: after editing a page, build the UI again (the start scripts
 * do when a file under ``docs/`` is newer than the build).
 */
import { buildPages, buildSections, parseNav } from './docs'

const markdown = import.meta.glob<string>('../../../docs/**/*.md', { query: '?raw', import: 'default', eager: true })
/** Diagrams are inlined, so they take the app's colours and follow its light and dark theme. */
const diagrams = import.meta.glob<string>('../../../docs/**/*.svg', { query: '?raw', import: 'default', eager: true })
const images = import.meta.glob<string>('../../../docs/**/*.{png,jpg,jpeg,gif,webp}', { query: '?url', import: 'default', eager: true })

const below = (file: string) => file.replace(/\\/g, '/').replace(/^.*?\/docs\//, '')
const keyed = (files: Record<string, string>) => new Map(Object.entries(files).map(([file, value]) => [below(file), value]))

export const PAGES = buildPages(markdown)
export const NAV = parseNav(PAGES.get('')?.text ?? '', PAGES)
export const SECTIONS = buildSections(PAGES)
/** ``assets/diagrams/x.svg`` → the SVG's source. */
export const DIAGRAMS = keyed(diagrams)
/** ``assets/x.png`` → its URL in the build. */
export const IMAGES = keyed(images)
