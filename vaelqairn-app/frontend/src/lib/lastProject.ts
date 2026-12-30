import { useSyncExternalStore } from 'react'
import { sectionPath, type ProjectSection } from './paths'
import { STORAGE_KEYS } from './storageKeys'

/** The last project the user worked in, kept in localStorage (memory only when storage is unavailable). */
let memory: string | null = null
let memoryOnly = false
const listeners = new Set<() => void>()

export function readLastProject(): string | null {
  try {
    if (!memoryOnly) memory = localStorage.getItem(STORAGE_KEYS.lastProject)
    return memory
  } catch {
    return memory
  }
}

function write(id: string | null) {
  memory = id
  try {
    if (id) localStorage.setItem(STORAGE_KEYS.lastProject, id)
    else localStorage.removeItem(STORAGE_KEYS.lastProject)
    memoryOnly = false
  } catch {
    memoryOnly = true
  }
  for (const l of listeners) l()
}

export function rememberProject(id: string) {
  if (readLastProject() !== id) write(id)
}

/** After deleting a project (or finding it gone): stop offering it. */
export function forgetProject(id: string) {
  if (readLastProject() === id) write(null)
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  const onStorage = (e: StorageEvent) => {
    if (e.storageArea === localStorage && (e.key === STORAGE_KEYS.lastProject || e.key === null)) {
      memoryOnly = false
      listener()
    }
  }
  window.addEventListener('storage', onStorage)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', onStorage)
  }
}

export function useLastProject(): string | null {
  return useSyncExternalStore(subscribe, readLastProject, () => null)
}

/** A project page opened from a library or app page (e.g. "New Run" with this prompt set): the
 * last-used project's page, or the projects home when there is none yet. */
export function lastProjectPath(section: ProjectSection, search?: string): string {
  const last = readLastProject()
  return last ? sectionPath(last, section, search) : '/'
}
