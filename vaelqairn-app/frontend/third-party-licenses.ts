// Build plugin: writes THIRD_PARTY_LICENSES.txt next to the bundle, with the license text of every npm
// package whose code ends up in it. MIT, ISC and BSD licenses require their notice in every copy,
// minified ones included, and the minifier strips the comments that carry it.
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import type { Plugin } from 'vite'

const NODE_MODULES = '/node_modules/'
const LICENSE_FILE = /^(licen[cs]e|copying|notice)(\.(md|txt))?$/i

interface PackageNotice {
  name: string
  version: string
  license: string
  repository: string
  texts: string[]
}

/** The package directory a bundled module comes from, or null for the app's own code. */
function packageDir(moduleId: string): string | null {
  const id = moduleId.replace(/^\0/, '').split('?')[0].replace(/\\/g, '/')
  const at = id.lastIndexOf(NODE_MODULES)
  if (at < 0) return null
  const parts = id.slice(at + NODE_MODULES.length).split('/')
  const depth = parts[0].startsWith('@') ? 2 : 1
  return id.slice(0, at + NODE_MODULES.length) + parts.slice(0, depth).join('/')
}

const MIT_PERMISSION = `Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`

/** The `package.json` fields read here. */
interface PackageManifest {
  name: string
  version: string
  license?: string
  author?: string | { name?: string }
  repository?: string | { url?: string }
}

function authorOf(pkg: PackageManifest): string {
  return (typeof pkg.author === 'string' ? pkg.author : (pkg.author?.name ?? '')).replace(/\s*[<(].*$/, '')
}

function readNotice(dir: string): PackageNotice | null {
  const manifest = path.join(dir, 'package.json')
  if (!existsSync(manifest)) return null
  const pkg = JSON.parse(readFileSync(manifest, 'utf8')) as PackageManifest
  const repo = typeof pkg.repository === 'string' ? pkg.repository : (pkg.repository?.url ?? '')
  const license = pkg.license ?? 'UNKNOWN'
  const texts = readdirSync(dir)
    .filter((file) => LICENSE_FILE.test(file))
    .sort()
    .map((file) => readFileSync(path.join(dir, file), 'utf8').trim())
  if (!texts.length && license === 'MIT') {
    // The package declares MIT but ships no license file: the standard text, with its author.
    const author = authorOf(pkg)
    texts.push(`MIT License${author ? `\n\nCopyright (c) ${author}` : ''}\n\n${MIT_PERMISSION}`)
  }
  return { name: pkg.name, version: pkg.version, license, repository: repo, texts }
}

function render(notices: PackageNotice[]): string {
  const rule = '-'.repeat(78)
  const header = [
    'Third-party software in the Vaelqairn web UI',
    '',
    'The built UI bundles the npm packages below. Each is listed with its license text as shipped in',
    'the package. Generated at build time by frontend/third-party-licenses.ts.',
  ]
  const sections = notices.map((n) =>
    [
      rule,
      `${n.name} ${n.version}`,
      `License: ${n.license}`,
      ...(n.repository ? [`Repository: ${n.repository}`] : []),
      '',
      ...(n.texts.length ? n.texts : ['(The package ships no license file; see its repository.)']),
    ].join('\n'),
  )
  return [header.join('\n'), ...sections, ''].join('\n\n')
}

/** `alwaysInclude` names packages that reach the bundle without a module id, such as Tailwind's CSS. */
export function thirdPartyLicenses(
  alwaysInclude: string[] = [],
  fileName = 'THIRD_PARTY_LICENSES.txt',
): Plugin {
  return {
    name: 'vaelqairn-third-party-licenses',
    apply: 'build',
    generateBundle(_options, bundle) {
      const dirs = new Set(alwaysInclude.map((name) => path.resolve('node_modules', name).replace(/\\/g, '/')))
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') continue
        for (const id of output.moduleIds) {
          const dir = packageDir(id)
          if (dir) dirs.add(dir)
        }
      }
      const byKey = new Map<string, PackageNotice>()
      for (const dir of dirs) {
        const notice = readNotice(dir)
        if (notice) byKey.set(`${notice.name}@${notice.version}`, notice)
      }
      const notices = [...byKey.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
      this.emitFile({ type: 'asset', fileName, source: render(notices) })
    },
  }
}
