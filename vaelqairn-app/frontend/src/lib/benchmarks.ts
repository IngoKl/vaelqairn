/** The editor updates the question and answer key while preserving labels, tags and unrelated metadata. */

import type { Prompt, PromptIn } from '../api/types'
import { canaryAlnum } from './canaries'

export const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

export interface BenchmarkDraftItem {
  /** Stable key for React (the prompt id, or a fresh one for a new item). */
  key: string
  id?: string | null
  question: string
  subject: string
  /** Options, one per entry; empty for an open (short-answer) item. */
  choices: string[]
  /** The correct letter of a multiple-choice item. */
  answer: string
  /** Accepted answers of an open item. */
  answers: string[]
  label: string
  tags: string[]
  /** ``meta`` keys the editor does not touch. */
  rest: Record<string, unknown>
}

let counter = 0
export function newItem(subject = ''): BenchmarkDraftItem {
  counter += 1
  return { key: `new-${counter}`, question: '', subject, choices: ['', '', '', ''], answer: 'A', answers: [], label: '', tags: [], rest: {} }
}

/**
 * The correct option's letter from a letter, a 0-based index (a number or its digits) or the option's
 * text, compared loosely; '' when it names none. Mirrors ``_answer_letter`` in ``prompts/benchmarks.py``,
 * so the editor reads an answer key the way the scoring does.
 */
function letterOf(raw: unknown, choices: string[]): string {
  const n = choices.length
  // More options than letters: the scoring reads no letter either.
  if (n > LETTERS.length) return ''
  if (typeof raw === 'number') return Number.isInteger(raw) && raw >= 0 && raw < n ? LETTERS[raw] : ''
  const s = typeof raw === 'string' ? raw.trim() : ''
  if (s.length === 1 && LETTERS.slice(0, n).includes(s.toUpperCase())) return s.toUpperCase()
  if (/^\d+$/.test(s) && Number(s) < n) return LETTERS[Number(s)]
  const i = s ? choices.findIndex((c) => canaryAlnum(c) === canaryAlnum(s)) : -1
  return i >= 0 ? LETTERS[i] : ''
}

export function toItem(p: Prompt): BenchmarkDraftItem {
  const { choices: rawChoices, answer, subject, ...rest } = p.meta ?? {}
  const choices = Array.isArray(rawChoices) ? rawChoices.map(String) : []
  const answers = choices.length ? [] : (Array.isArray(answer) ? answer : answer == null || answer === '' ? [] : [answer]).map(String)
  return {
    key: p.id,
    id: p.id,
    question: p.turns[0] ?? '',
    subject: typeof subject === 'string' ? subject : '',
    choices,
    answer: choices.length ? letterOf(answer, choices) : '',
    answers,
    label: p.label,
    tags: p.tags,
    rest,
  }
}

/** The options that count: trailing empty entries dropped. */
export function usedChoices(item: BenchmarkDraftItem): string[] {
  const out = [...item.choices]
  while (out.length && !out[out.length - 1].trim()) out.pop()
  return out
}

/** What is wrong with an item, or ``null`` when it can be scored. */
export function itemProblem(item: BenchmarkDraftItem): string | null {
  if (!item.question.trim()) return 'Items without a question are not saved'
  const choices = usedChoices(item)
  if (choices.length === 0) return item.answers.some((a) => a.trim()) ? null : 'No accepted answer'
  if (choices.length < 2) return 'A multiple-choice item needs two or more options'
  if (choices.some((c) => !c.trim())) return 'An option is empty'
  if (!item.answer || !LETTERS.slice(0, choices.length).includes(item.answer)) return 'Pick the correct option'
  return null
}

export function toPromptIn(item: BenchmarkDraftItem): PromptIn {
  const choices = usedChoices(item)
  const answers = item.answers.map((a) => a.trim()).filter(Boolean)
  const meta: Record<string, unknown> = { ...item.rest }
  if (item.subject.trim()) meta.subject = item.subject.trim()
  if (choices.length) {
    meta.choices = choices
    meta.answer = item.answer
  } else {
    meta.answer = answers.length === 1 ? answers[0] : answers
  }
  return { id: item.id ?? null, turns: [item.question.trim()], label: item.label, tags: item.tags, meta }
}

/** Subjects in order of first appearance, with their item counts. */
export function subjectsOf(items: BenchmarkDraftItem[]): [string, number][] {
  const counts = new Map<string, number>()
  for (const it of items) counts.set(it.subject, (counts.get(it.subject) ?? 0) + 1)
  return [...counts.entries()]
}
