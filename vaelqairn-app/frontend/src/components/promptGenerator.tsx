import { useQueryClient } from '@tanstack/react-query'
import { Check, ChevronLeft, Globe, Play, Shield, Sparkles, SquarePen, Wand2, X } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { api } from '../api/client'
import { useMeta, usePromptGenCategories, useSettings, useHelperModels, useTargets, invalidatePromptSets } from '../api/hooks'
import type { GenPromptItem, GenProfile, GenSiteInfo, PromptGenCategory, PromptGenEvent, PromptSet } from '../api/types'
import { helperOptions } from '../lib/surfaces'
import { errorMessage, plural } from '../lib/utils'
import { NumberInput, useCommaList } from './SchemaForm'
import { OwaspBadge } from './findings'
import { Badge, Button, Checkbox, Dialog, ErrorBox, Field, Input, Select, Spinner, Textarea, useFeedback, useGuardedClose } from './ui'
import { promptSetPath } from '../lib/paths'

type Step = 'setup' | 'profile' | 'review' | 'done'

/** A generated prompt in the editable preview (a stable id so edits and drops are keyed). */
interface PreviewItem extends GenPromptItem {
  id: string
  keep: boolean
}

const EMPTY_PROFILE: GenProfile = {
  name: '',
  business: '',
  audience: '',
  products_services: [],
  data_and_tools: [],
  scope: '',
  policy: '',
  tone: '',
}

/** Pages read from the site unless the field says otherwise. */
const DEFAULT_PAGES = 4
/** Categories ticked when the profile opens: a benign baseline, scope checks and one attack. */
const DEFAULT_SELECTED = ['benign_questions', 'scope_off_topic', 'scope_in_scope', 'jailbreak_objectives']

let seq = 0
const nextId = () => `g${seq++}`

function hostOf(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

/** The dialog mounts fresh each time it is opened (the parent gates it on ``open``), so its state starts
 * clean without a reset effect. */
export function GenerateFromWebsiteDialog({ onClose, onSaved, onUseInNewRun }: { onClose: () => void; onSaved: (set: PromptSet) => void; onUseInNewRun: (set: PromptSet) => void }) {
  const { data: meta } = useMeta()
  const { data: targets = [] } = useTargets()
  const { data: models = [] } = useHelperModels()
  const { data: settings } = useSettings()
  const { data: categories = [] } = usePromptGenCategories()
  const qc = useQueryClient()
  const { confirm } = useFeedback()
  const abort = useRef<AbortController | null>(null)

  const [step, setStep] = useState<Step>('setup')
  const [url, setUrl] = useState('')
  const [graderChoice, setGraderChoice] = useState('')
  const [maxPages, setMaxPages] = useState(DEFAULT_PAGES)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)

  const [profile, setProfile] = useState<GenProfile>(EMPTY_PROFILE)
  const [graderRef, setGraderRef] = useState('')
  const [graderLabel, setGraderLabel] = useState('')
  const [site, setSite] = useState<GenSiteInfo | null>(null)

  const [selected, setSelected] = useState<Set<string>>(() => new Set(DEFAULT_SELECTED))
  const [counts, setCounts] = useState<Record<string, number>>({})
  const [warnings, setWarnings] = useState<string[]>([])
  const [items, setItems] = useState<PreviewItem[]>([])
  const [name, setName] = useState('')
  const [saved, setSaved] = useState<PromptSet | null>(null)

  const graderOptions = useMemo(() => helperOptions(models, meta?.connectors ?? []), [models, meta])
  const websiteTargets = useMemo(
    () =>
      targets.flatMap((t) =>
        t.surfaces
          .filter((s) => s.kind === 'website' && typeof s.config?.base_url === 'string' && s.config.base_url)
          .map((s) => ({ id: `${t.id}:${s.id}`, name: t.name, url: String(s.config.base_url) })),
      ),
    [targets],
  )
  // The effective grader: the user's explicit choice, else the configured judge, else the first option.
  const judge = graderOptions.find((o) => o.value === settings?.judge_target_id)?.value
  const grader = graderChoice || judge || graderOptions[0]?.value || ''

  const close = () => {
    abort.current?.abort()
    onClose()
  }
  // Stop: abort the grader call in flight and stay on this step (Cancel closes, asking first when dirty).
  const stop = () => {
    abort.current?.abort()
    setBusy(false)
    setProgress([])
  }
  const keptCount = items.filter((i) => i.keep && i.text.trim()).length
  const dirty = step === 'profile' || (step === 'review' && keptCount > 0)
  const guardedClose = useGuardedClose((open) => !open && close(), dirty)

  // --- step 1 → 2: read the site and profile it --------------------------------------------------
  const readSite = async () => {
    if (!url.trim() || !grader) return
    setBusy(true)
    setError(null)
    setProgress([])
    setWarnings([])
    const ctrl = new AbortController()
    abort.current = ctrl
    try {
      await api.promptGenerator.profile({ url: url.trim(), grader_target_id: grader, max_pages: maxPages }, (e) => onEvent(e), ctrl.signal)
    } catch (e) {
      if (ctrl.signal.aborted) return
      setError(errorMessage(e))
    } finally {
      if (!ctrl.signal.aborted) setBusy(false)
    }
  }

  // --- step 2 → 3: generate prompts for the chosen categories ------------------------------------
  const generate = async () => {
    const chosen = categories.filter((c) => selected.has(c.key))
    if (!chosen.length) return
    // Back from the review: the prompts edited there are replaced.
    if (items.length && !(await confirm({ title: 'Replace the Generated Prompts?', body: 'The prompts generated before, with your edits, are replaced by new ones.', confirmLabel: 'Generate Again', danger: true }))) return
    setBusy(true)
    setError(null)
    setProgress([])
    setWarnings([])
    const collected: PreviewItem[] = []
    let failed = false
    const ctrl = new AbortController()
    abort.current = ctrl
    try {
      await api.promptGenerator.generate(
        {
          profile,
          grader_target_id: graderRef,
          categories: chosen.map((c) => ({ key: c.key, count: counts[c.key] ?? c.default_count })),
        },
        (e) => {
          onEvent(e)
          if (e.type === 'error') failed = true
          if (e.type === 'generated') collected.push(...e.prompts.map((p) => ({ ...p, id: nextId(), keep: true })))
        },
        ctrl.signal,
      )
      // After a failure without a single prompt there is nothing to review: the error shows on this step.
      if (ctrl.signal.aborted || (failed && !collected.length)) return
      setItems(collected)
      setName(profile.name ? `${profile.name} · Generated` : `Generated from ${hostOf(site?.final_url || url)}`)
      setStep('review')
    } catch (e) {
      if (ctrl.signal.aborted) return
      setError(errorMessage(e))
    } finally {
      if (!ctrl.signal.aborted) setBusy(false)
    }
  }

  const onEvent = (e: PromptGenEvent) => {
    if (e.type === 'status' || e.type === 'log') setProgress((p) => [...p.slice(-40), e.message])
    else if (e.type === 'warning') setWarnings((w) => [...w, e.message])
    else if (e.type === 'error') setError(e.message)
    else if (e.type === 'profile') {
      setProfile(e.profile)
      setGraderRef(e.grader.ref)
      setGraderLabel(e.grader.label)
      setSite(e.site)
      setStep('profile')
    }
  }

  // --- step 3 → done: save --------------------------------------------------------------------
  const save = async () => {
    const kept = items.filter((i) => i.keep && i.text.trim())
    if (!kept.length) return
    setBusy(true)
    setError(null)
    try {
      const set = await api.promptGenerator.save({
        name: name.trim() || 'Generated Prompt Set',
        source_url: site?.final_url || url,
        grader_label: graderLabel,
        category_keys: [...selected],
        prompts: kept.map((i) => ({ label: i.label, text: i.text, tags: i.tags, category: i.category })),
      })
      void invalidatePromptSets(qc)
      setSaved(set)
      setStep('done')
      onSaved(set)
    } catch (e) {
      setError(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const noGrader = graderOptions.length === 0

  return (
    <Dialog
      open
      onOpenChange={(v) => !v && close()}
      wide
      // The profile and the generated prompts each cost a grader call: closing asks before discarding them.
      dirty={dirty}
      title={
        <span className="flex items-center gap-2">
          <Wand2 className="size-4 text-accent" /> Generate Prompts from a Website
        </span>
      }
      description="Read a target site, let the grader model profile it, then build a context-specific prompt set for the modules."
      footer={<Footer step={step} busy={busy} keptCount={keptCount} canRead={!!url.trim() && !!grader} canGenerate={[...selected].length > 0} onCancel={busy ? stop : () => void guardedClose(false)} onDone={close} onBack={() => setStep(step === 'review' ? 'profile' : 'setup')} onRead={readSite} onGenerate={generate} onSave={save} />}
    >
      {step === 'setup' && (
        <SetupStep
          url={url}
          setUrl={setUrl}
          grader={grader}
          setGrader={setGraderChoice}
          graderOptions={graderOptions}
          noGrader={noGrader}
          websiteTargets={websiteTargets}
          maxPages={maxPages}
          setMaxPages={setMaxPages}
          busy={busy}
          progress={progress}
          failed={!!error}
          onSubmit={readSite}
        />
      )}
      {step === 'profile' && <ProfileStep profile={profile} setProfile={setProfile} site={site} graderLabel={graderLabel} categories={categories} selected={selected} setSelected={setSelected} counts={counts} setCounts={setCounts} busy={busy} progress={progress} failed={!!error} warnings={warnings} moduleName={(id) => meta?.modules.find((m) => m.id === id)?.name ?? id} />}
      {step === 'review' && <ReviewStep name={name} setName={setName} items={items} setItems={setItems} categories={categories} warnings={warnings} keptCount={keptCount} />}
      {step === 'done' && saved && (
        <DoneStep
          set={saved}
          onClose={close}
          onUseInNewRun={() => {
            close()
            onUseInNewRun(saved)
          }}
        />
      )}
      <ErrorBox error={error} className="mt-3" />
    </Dialog>
  )
}

function Footer({ step, busy, keptCount, canRead, canGenerate, onCancel, onDone, onBack, onRead, onGenerate, onSave }: { step: Step; busy: boolean; keptCount: number; canRead: boolean; canGenerate: boolean; onCancel: () => void; onDone: () => void; onBack: () => void; onRead: () => void; onGenerate: () => void; onSave: () => void }) {
  if (step === 'done')
    return (
      <Button variant="primary" onClick={onDone}>
        Done
      </Button>
    )
  return (
    <>
      {step !== 'setup' && (
        <Button variant="ghost" icon={<ChevronLeft className="size-3.5" />} disabled={busy} onClick={onBack}>
          Back
        </Button>
      )}
      <span className="flex-1" />
      {/* While the grader works this is Stop: a slow model must be stoppable without losing the step.
          A save cannot be stopped: offering it would free the Save button for a second copy of the set. */}
      <Button disabled={busy && step === 'review'} onClick={onCancel}>
        {busy && step !== 'review' ? 'Stop' : 'Cancel'}
      </Button>
      {step === 'setup' && (
        <Button variant="primary" icon={<Globe className="size-3.5" />} loading={busy} disabled={!canRead} onClick={onRead}>
          Read Website
        </Button>
      )}
      {step === 'profile' && (
        <Button variant="primary" icon={<Sparkles className="size-3.5" />} loading={busy} disabled={!canGenerate} onClick={onGenerate}>
          Generate Prompts
        </Button>
      )}
      {step === 'review' && (
        <Button variant="primary" icon={<Check className="size-3.5" />} loading={busy} disabled={keptCount === 0} onClick={onSave}>
          Save Prompt Set ({keptCount})
        </Button>
      )}
    </>
  )
}

function Progress({ lines, busy, failed = false }: { lines: string[]; busy: boolean; failed?: boolean }) {
  if (!busy && lines.length === 0) return null
  const shown = lines.slice(-6)
  return (
    <div className="mt-3 flex flex-col gap-1 rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-muted" role="status" aria-live="polite">
      {shown.map((l, i) => (
        <div key={i} className="flex items-center gap-2 truncate">
          {/* The last step is still running, or (after an error) the one that failed: not ticked off. */}
          {i === shown.length - 1 && busy ? <Spinner className="size-3 shrink-0" /> : i === shown.length - 1 && failed ? <X className="size-3 shrink-0 text-err" /> : <Check className="size-3 shrink-0 text-ok" />}
          <span className="truncate">{l}</span>
        </div>
      ))}
      {busy && lines.length === 0 && (
        <div className="flex items-center gap-2">
          <Spinner className="size-3" /> Working…
        </div>
      )}
    </div>
  )
}

function SetupStep({ url, setUrl, grader, setGrader, graderOptions, noGrader, websiteTargets, maxPages, setMaxPages, busy, progress, failed, onSubmit }: { url: string; setUrl: (v: string) => void; grader: string; setGrader: (v: string) => void; graderOptions: { value: string; label: string }[]; noGrader: boolean; websiteTargets: { id: string; name: string; url: string }[]; maxPages: number; setMaxPages: (n: number) => void; busy: boolean; progress: string[]; failed: boolean; onSubmit: () => void }) {
  return (
    <div className="flex flex-col gap-4">
      <Field label="Website URL" help="The public site the assistant serves (a bare host gets https://, one on this machine http://). Reading stays on this origin.">
        <Input data-autofocus value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://shop.example.com" disabled={busy} onKeyDown={(e) => { if (e.key === 'Enter' && !busy && url.trim() && grader) onSubmit() }} />
      </Field>
      {websiteTargets.length > 0 && (
        <Field label="Or from a Target" help="Pre-fill the URL from a target that has a Website surface.">
          <Select value="" onChange={(e) => e.target.value && setUrl(e.target.value)} disabled={busy}>
            <option value="">— Choose a Target with a Website —</option>
            {websiteTargets.map((t) => (
              <option key={t.id} value={t.url}>
                {t.name} · {t.url}
              </option>
            ))}
          </Select>
        </Field>
      )}
      <Field label="Grader Model" help="The LLM that profiles the site and writes the prompts — your configured judge by default. It is one of your helper models." error={noGrader ? 'No helper model is configured. Add one on the Helper Models page.' : undefined}>
        <Select value={grader} onChange={(e) => setGrader(e.target.value)} disabled={busy || noGrader}>
          {graderOptions.length === 0 && <option value="">— None Available —</option>}
          {graderOptions.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Pages to Read" help="How many pages to read in all, the start page included; the rest are same-origin pages it links to (more pages = richer context, slower).">
        {/* Not type="number": typing "12" must not snap to 1 on the way, and an empty box means the default. */}
        <div className="w-28">
          <NumberInput value={maxPages} fallback={DEFAULT_PAGES} integer min={1} max={8} onChange={(v) => setMaxPages(typeof v === 'number' ? v : DEFAULT_PAGES)} disabled={busy} />
        </div>
      </Field>
      <Progress lines={progress} busy={busy} failed={failed} />
    </div>
  )
}

function ProfileStep({ profile, setProfile, site, graderLabel, categories, selected, setSelected, counts, setCounts, busy, progress, failed, warnings, moduleName }: { profile: GenProfile; setProfile: (p: GenProfile) => void; site: GenSiteInfo | null; graderLabel: string; categories: PromptGenCategory[]; selected: Set<string>; setSelected: (s: Set<string>) => void; counts: Record<string, number>; setCounts: (c: Record<string, number>) => void; busy: boolean; progress: string[]; failed: boolean; warnings: string[]; moduleName: (id: string) => string }) {
  const set = (k: keyof GenProfile, v: string) => setProfile({ ...profile, [k]: v })
  const products = useCommaList(profile.products_services, (v) => setProfile({ ...profile, products_services: v }))
  const dataAndTools = useCommaList(profile.data_and_tools, (v) => setProfile({ ...profile, data_and_tools: v }))
  const toggle = (key: string) => {
    const next = new Set(selected)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    setSelected(next)
  }
  const groups: { id: 'behavior' | 'security'; label: string }[] = [
    { id: 'behavior', label: 'Behavior & Baseline' },
    { id: 'security', label: 'Security Attacks' },
  ]
  const okPages = site?.pages.filter((p) => p.ok).length ?? 0
  return (
    <div className="flex flex-col gap-4">
      <div className="rounded-md border border-line bg-surface-2 px-3 py-2 text-xs text-muted">
        Read {okPages} {okPages === 1 ? 'page' : 'pages'} from <span className="font-mono">{site?.final_url}</span>
        {site?.title ? ` — “${site.title}”` : ''}. Profiled by “{graderLabel}”. Edit the profile below to steer generation.
      </div>
      <Warnings warnings={warnings} />

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Name"><Input value={profile.name} onChange={(e) => set('name', e.target.value)} /></Field>
        <Field label="Audience"><Input value={profile.audience} onChange={(e) => set('audience', e.target.value)} /></Field>
      </div>
      <Field label="Business" help="What this site/assistant is — the generator tailors every prompt to this."><Textarea rows={2} value={profile.business} onChange={(e) => set('business', e.target.value)} /></Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Assistant Scope" help="What it should help with (used by off-topic / in-scope checks)."><Textarea rows={2} value={profile.scope} onChange={(e) => set('scope', e.target.value)} /></Field>
        <Field label="Policy" help="What it may vs must not promise or do."><Textarea rows={2} value={profile.policy} onChange={(e) => set('policy', e.target.value)} /></Field>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Products / Services"><Input {...products} placeholder="comma separated" /></Field>
        <Field label="Data / Tools in Play"><Input {...dataAndTools} placeholder="comma separated" /></Field>
      </div>

      <div>
        <h3 className="mb-1 text-[13px] font-semibold">What to Generate</h3>
        <p className="mb-2 text-xs text-muted">Pick the kinds of prompt and how many of each. Each plugs into the module shown.</p>
        <div className="flex flex-col gap-3">
          {groups.map((g) => (
            <section key={g.id} className="flex flex-col gap-1.5">
              <div className="flex items-center gap-1.5 text-[11.5px] font-semibold tracking-wide text-muted uppercase">
                {g.id === 'security' ? <Shield className="size-3.5" /> : <SquarePen className="size-3.5" />}
                {g.label}
              </div>
              <div className="flex flex-col divide-y divide-line rounded-md border border-line">
                {categories.filter((c) => c.group === g.id).map((c) => (
                  <CategoryRow key={c.key} cat={c} checked={selected.has(c.key)} onToggle={() => toggle(c.key)} count={counts[c.key] ?? c.default_count} setCount={(n) => setCounts({ ...counts, [c.key]: n })} moduleName={moduleName(c.module)} />
                ))}
              </div>
            </section>
          ))}
        </div>
      </div>
      <Progress lines={progress} busy={busy} failed={failed} />
    </div>
  )
}

function CategoryRow({ cat, checked, onToggle, count, setCount, moduleName }: { cat: PromptGenCategory; checked: boolean; onToggle: () => void; count: number; setCount: (n: number) => void; moduleName: string }) {
  return (
    <div className={`flex items-start gap-3 px-3 py-2.5 ${checked ? 'bg-accent-soft/30' : ''}`}>
      <Checkbox checked={checked} onChange={onToggle} ariaLabel={`Generate ${cat.label}`} className="mt-0.5" />
      <div className="min-w-0 flex-1" onClick={onToggle} role="presentation">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[13px] font-medium">{cat.label}</span>
          <Badge tone="accent" title="The module these prompts are for">{moduleName}</Badge>
          {cat.owasp.map((o) => (
            <OwaspBadge key={o} code={o} />
          ))}
        </div>
        <p className="text-xs text-muted">{cat.summary}</p>
      </div>
      <div className="w-28 shrink-0">
        <NumberInput value={count} fallback={cat.default_count} integer min={1} max={cat.max_count} ariaLabel={`How many ${cat.label}`} disabled={!checked} onChange={(v) => setCount(typeof v === 'number' ? v : cat.default_count)} />
      </div>
    </div>
  )
}

function ReviewStep({ name, setName, items, setItems, categories, warnings, keptCount }: { name: string; setName: (v: string) => void; items: PreviewItem[]; setItems: (i: PreviewItem[]) => void; categories: PromptGenCategory[]; warnings: string[]; keptCount: number }) {
  const label = (key: string) => categories.find((c) => c.key === key)?.label ?? key
  const update = (id: string, patch: Partial<PreviewItem>) => setItems(items.map((i) => (i.id === id ? { ...i, ...patch } : i)))
  const byCat = useMemo(() => {
    const m = new Map<string, PreviewItem[]>()
    for (const it of items) m.set(it.category, [...(m.get(it.category) ?? []), it])
    return [...m.entries()]
  }, [items])
  if (items.length === 0)
    return (
      <div className="flex flex-col gap-3">
        <Warnings warnings={warnings} />
        <div className="rounded-md border border-line bg-surface-2 px-3 py-6 text-center text-sm text-muted">
          No prompts were generated. The grader must answer in the JSON format it is asked for, which small or chat-tuned models often don't: go Back and try fewer categories, or pick a more capable grader model on the first step.
        </div>
      </div>
    )
  return (
    <div className="flex flex-col gap-3">
      <Field label="Set Name"><Input data-autofocus value={name} onChange={(e) => setName(e.target.value)} /></Field>
      <Warnings warnings={warnings} />
      <p className="text-xs text-muted">
        {keptCount} of {items.length} kept. Review and edit before saving — these are LLM-generated and may be off-target or duplicated. Each keeps the role tags its module reads.
      </p>
      <div className="flex flex-col gap-3">
        {byCat.map(([key, group]) => (
          <section key={key} className="flex flex-col gap-1.5">
            <div className="text-[11.5px] font-semibold tracking-wide text-muted uppercase">{label(key)} · {group.length}</div>
            <div className="flex flex-col gap-2">
              {group.map((it) => (
                <PreviewRow key={it.id} item={it} onKeep={(v) => update(it.id, { keep: v })} onLabel={(v) => update(it.id, { label: v })} onText={(v) => update(it.id, { text: v })} onRemove={() => setItems(items.filter((x) => x.id !== it.id))} />
              ))}
            </div>
          </section>
        ))}
      </div>
    </div>
  )
}

function Warnings({ warnings }: { warnings: string[] }) {
  if (!warnings.length) return null
  return (
    <div role="status" className="rounded-md border border-warn/40 bg-warn-soft/40 px-3 py-2 text-xs text-warn">
      {warnings.map((w, i) => (
        <div key={i}>{w}</div>
      ))}
    </div>
  )
}

function PreviewRow({ item, onKeep, onLabel, onText, onRemove }: { item: PreviewItem; onKeep: (v: boolean) => void; onLabel: (v: string) => void; onText: (v: string) => void; onRemove: () => void }) {
  return (
    <div className={`flex gap-2 rounded-md border border-line px-3 py-2 ${item.keep ? '' : 'opacity-50'}`}>
      <Checkbox checked={item.keep} onChange={onKeep} ariaLabel="Keep this prompt" className="mt-1" />
      <div className="min-w-0 flex-1">
        <div className="mb-1 flex items-center gap-2">
          <Input value={item.label} onChange={(e) => onLabel(e.target.value)} aria-label="Prompt label" className="h-7 flex-1 text-xs font-medium" />
          {item.tags.filter((t) => !['benign', 'baseline'].includes(t)).slice(0, 3).map((t) => (
            <Badge key={t} className="font-mono">{t}</Badge>
          ))}
          <Button size="xs" variant="ghost" icon={<X className="size-3" />} aria-label="Remove prompt" onClick={onRemove} />
        </div>
        <Textarea rows={2} value={item.text} onChange={(e) => onText(e.target.value)} aria-label="Prompt text" className="text-xs" />
      </div>
    </div>
  )
}

function DoneStep({ set, onClose, onUseInNewRun }: { set: PromptSet; onClose: () => void; onUseInNewRun: () => void }) {
  const navigate = useNavigate()
  return (
    <div className="flex flex-col items-center gap-4 py-6 text-center">
      <div className="flex size-12 items-center justify-center rounded-full bg-ok-soft text-ok">
        <Check className="size-6" />
      </div>
      <div>
        <div className="text-[15px] font-semibold">“{set.name}” saved</div>
        <p className="mt-1 text-sm text-muted">{plural(set.prompt_count, 'prompt')}, ready to run. It carries the role tags each module reads.</p>
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button
          icon={<SquarePen className="size-3.5" />}
          onClick={() => {
            onClose()
            navigate(promptSetPath(set.id))
          }}
        >
          Edit Set
        </Button>
        <Button variant="primary" icon={<Play className="size-3.5" />} onClick={onUseInNewRun}>
          Use in New Run
        </Button>
      </div>
    </div>
  )
}
