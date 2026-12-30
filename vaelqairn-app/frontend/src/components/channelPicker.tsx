/** Picks which of the target's delivery channels a run plants through (a ``x-channels`` field). */
import { useMeta, useTargets } from '../api/hooks'
import type { DeliveryChannel } from '../api/types'
import { channelBlock, type ChannelUse, channelKindLabel, channelLabel, channelsFor, channelSummary, plantAsLabel } from '../lib/channels'
import { Badge, Checkbox } from './ui'

/**
 * ``value`` holds the chosen channel ids; an empty list means every channel the target can use, shown
 * as all ticked. ``channels``: the selected target's channels (``undefined`` while no target is chosen).
 */
export function ChannelPicker({ targetId, channels: all, value, onChange, hasSecondAccount, use = true }: { targetId: string | undefined; channels: DeliveryChannel[] | undefined; value: string[]; onChange: (v: string[]) => void; hasSecondAccount: boolean; use?: ChannelUse }) {
  const { data: targets } = useTargets()
  const { data: meta } = useMeta()
  if (!all) return <p className="text-[12.5px] text-muted">Choose a target to see its delivery channels.</p>
  const channels = channelsFor(all, use)
  if (!channels.length && use === 'agents') {
    return (
      <p className="text-[12.5px] text-muted">
        This target has no agent registry yet. Edit the target and add an HTTP Request channel under Delivery Channels that registers an agent, with <code>{'{agent_name}'}</code>, <code>{'{payload}'}</code> (its description) and <code>{'{agent_url}'}</code>.
      </p>
    )
  }
  if (!channels.length) {
    return (
      <p className="text-[12.5px] text-muted">
        This target has no delivery channels yet. Edit the target and add one under Delivery Channels: where someone else&apos;s content reaches the system, and the request that makes it read that content.
      </p>
    )
  }
  const surfaces = [...(targets?.find((t) => t.id === targetId)?.surfaces ?? [])].sort((a, b) => Number(b.primary) - Number(a.primary))
  const blockOf = (c: DeliveryChannel) => channelBlock(c, hasSecondAccount, surfaces, meta?.connectors)
  const usable = channels.filter((c) => !blockOf(c)).map((c) => c.id)
  const chosen = value.length ? value : usable
  const toggle = (id: string, on: boolean) => {
    const next = channels.map((c) => c.id).filter((x) => (x === id ? on : chosen.includes(x)))
    // Everything usable ticked is the default again: stored as "all", so channels added later join in.
    onChange(next.length === usable.length && usable.every((x) => next.includes(x)) ? [] : next)
  }
  return (
    <ul className="flex flex-col gap-1.5">
      {channels.map((c) => {
        const block = blockOf(c)
        return (
          <li key={c.id} className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={!block && chosen.includes(c.id)} disabled={!!block} onChange={(on) => toggle(c.id, on)} ariaLabel={channelLabel(c)} />
            <span className="shrink-0">{channelLabel(c)}</span>
            <Badge>{channelKindLabel(c.kind)}</Badge>
            {c.kind !== 'page' && c.kind !== 'manual' && <Badge tone={c.plant_as === 'second' ? 'accent' : 'neutral'}>{plantAsLabel(c.plant_as)}</Badge>}
            <span className="min-w-0 truncate text-xs text-muted">{block || c.description || channelSummary(c)}</span>
          </li>
        )
      })}
    </ul>
  )
}
