import { useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { RunCreate, RunEstimate } from '../../api/types'
import { readableParamError } from '../../lib/moduleParams'
import { estimateKey } from '../../lib/newRun'
import { useOnChange } from '../../lib/useOnChange'
import { errorMessage } from '../../lib/utils'

/**
 * The server's estimate of the configuration as it is: the last answer stays visible while the next one
 * is on its way (``estimating``); a configuration that can't run yet (``blocked``) has none.
 * ``fromKnowledge`` is what the project's knowledge puts into parameters: it is not in the body, but
 * another value there needs a new estimate as well.
 */
export function useRunEstimate(body: RunCreate | null, fromKnowledge: Record<string, string[]>, blocked: boolean): { estimate: RunEstimate | null; error: string | null; estimating: boolean } {
  const bodyKey = body ? estimateKey(body) : ''
  const key = JSON.stringify(fromKnowledge) + bodyKey
  const [estimated, setEstimated] = useState<{ key: string; estimate: RunEstimate | null; error: string | null } | null>(null)
  useOnChange(blocked, (isBlocked) => {
    if (isBlocked) setEstimated(null)
  })
  useEffect(() => {
    if (blocked) return
    const request = JSON.parse(bodyKey) as RunCreate
    // An estimate for an older configuration that arrives late must not replace the current one.
    let stale = false
    const t = setTimeout(() => {
      api.runs
        .estimate(request)
        .then((e) => !stale && setEstimated({ key, estimate: e, error: null }))
        .catch((e: unknown) => !stale && setEstimated({ key, estimate: null, error: readableParamError(errorMessage(e)) }))
    }, 300)
    return () => {
      stale = true
      clearTimeout(t)
    }
  }, [bodyKey, key, blocked])
  return { estimate: blocked ? null : (estimated?.estimate ?? null), error: estimated?.error ?? null, estimating: !blocked && estimated?.key !== key }
}
