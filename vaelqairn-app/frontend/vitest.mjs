// Starts Vitest from the folder's real path. On Windows a terminal can report the drive letter in lower
// case (VS Code's does); Vitest then loads itself twice, once per spelling, and every test file fails.
import { realpathSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

process.chdir(realpathSync.native(process.cwd()))
await import(pathToFileURL(join(process.cwd(), 'node_modules/vitest/vitest.mjs')).href)
