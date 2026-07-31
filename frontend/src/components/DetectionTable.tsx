import { Fragment, useState } from 'react'
import type { Detection } from '../types'

interface DetectionTableProps {
  detections: Detection[]
  onUnblock?: (id: string) => void
  unblockingId?: string | null
  newIds?: Set<string>
  emptyMessage: string
}

const ML_COLOR = '#786FE0'
const SCAN_COLOR = '#E0567F'

function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString('en-US', { hour12: false })
}

/** Renders the flow like a raw packet-capture line (tcpdump/nmap style)
 * instead of a generic type label -- this is real networking notation,
 * not decoration. The [ML]/[SCAN] tag uses the categorical type colors
 * (distinct from the amber/cyan status colors), never the status hue. */
function PacketLine({ detection }: { detection: Detection }) {
  if (detection.detection_type === 'port_scan_heuristic') {
    return (
      <span className="font-mono text-[13px]">
        <span className="text-ink-bright">{detection.blocked_ip}</span>
        <span className="text-ink-dim"> {'>'} </span>
        <span className="text-ink-bright">*.*</span>
        <span className="font-semibold" style={{ color: SCAN_COLOR }}>
          {' '}
          [SCAN]
        </span>
        <span className="text-ink-dim"> ports={detection.distinct_ports_contacted}</span>
      </span>
    )
  }

  const flow = detection.flow_key
  return (
    <span className="font-mono text-[13px]">
      {flow ? (
        <>
          <span className="text-ink-bright">
            {flow.src_ip}:{flow.src_port}
          </span>
          <span className="text-ink-dim"> {'>'} </span>
          <span className="text-ink-bright">
            {flow.dst_ip}:{flow.dst_port}
          </span>
        </>
      ) : (
        <span className="text-ink-bright">{detection.blocked_ip}</span>
      )}
      <span className="font-semibold" style={{ color: ML_COLOR }}>
        {' '}
        [ML]
      </span>
      {detection.confidence !== undefined && (
        <span className="text-ink-dim"> conf={(detection.confidence * 100).toFixed(1)}%</span>
      )}
    </span>
  )
}

function StatusMark({ blocked, reviewed }: { blocked: boolean; reviewed: boolean }) {
  if (blocked) {
    return (
      <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-signal">
        <span className="h-1.5 w-1.5 rounded-full bg-signal" />
        Blocked
      </span>
    )
  }
  if (reviewed) {
    return (
      <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-resolved">
        <span className="h-1.5 w-1.5 rounded-full bg-resolved" />
        Unblocked
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-ink-dim">
      <span className="h-1.5 w-1.5 rounded-full bg-ink-dim" />
      Pending
    </span>
  )
}

function DetailPanel({ detection }: { detection: Detection }) {
  const features = detection.features
  return (
    <div className="border-t border-hairline bg-graphite/60 px-4 py-3">
      {features ? (
        <div className="grid grid-cols-2 gap-x-6 gap-y-1 font-mono text-xs sm:grid-cols-3 lg:grid-cols-4">
          {Object.entries(features).map(([key, value]) => (
            <div key={key} className="flex justify-between gap-2">
              <span className="text-ink-dim">{key}</span>
              <span className="text-ink-bright tabular-nums">
                {typeof value === 'number' ? value.toFixed(2) : String(value)}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <p className="font-sans text-xs text-ink-dim">
          No per-flow feature snapshot for this detection -- it was flagged by the
          port-scan heuristic (cross-flow port diversity), not a single flow's model score.
        </p>
      )}
    </div>
  )
}

export function DetectionTable({
  detections,
  onUnblock,
  unblockingId,
  newIds,
  emptyMessage,
}: DetectionTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null)

  if (detections.length === 0) {
    return (
      <div className="rounded-md border border-dashed border-hairline py-16 text-center font-sans text-sm text-ink-dim">
        {emptyMessage}
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-md border border-hairline">
      <table className="min-w-full border-collapse text-sm">
        <thead>
          <tr className="border-b border-hairline bg-graphite/40">
            <th className="px-4 py-2.5 text-left font-sans text-[11px] font-medium uppercase tracking-wider text-ink-dim">
              Time
            </th>
            <th className="px-4 py-2.5 text-left font-sans text-[11px] font-medium uppercase tracking-wider text-ink-dim">
              Flow
            </th>
            <th className="px-4 py-2.5 text-left font-sans text-[11px] font-medium uppercase tracking-wider text-ink-dim">
              Status
            </th>
            {onUnblock && <th className="px-4 py-2.5" />}
          </tr>
        </thead>
        <tbody>
          {detections.map((detection) => {
            const isExpanded = expandedId === detection.id
            return (
              <Fragment key={detection.id}>
                <tr
                  onClick={() => setExpandedId(isExpanded ? null : detection.id)}
                  className={`cursor-pointer border-b border-hairline last:border-b-0 hover:bg-white/[0.02] ${
                    detection.blocked ? 'border-l-2 border-l-signal' : 'border-l-2 border-l-transparent'
                  } ${newIds?.has(detection.id) ? 'animate-[row-arrive_1.8s_ease-out]' : ''}`}
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-ink-dim">
                    {formatTime(detection.detected_at)}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <PacketLine detection={detection} />
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <StatusMark blocked={detection.blocked} reviewed={detection.reviewed} />
                  </td>
                  {onUnblock && (
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      {detection.blocked && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            onUnblock(detection.id)
                          }}
                          disabled={unblockingId === detection.id}
                          className="rounded border border-hairline px-3 py-1 font-sans text-xs font-medium text-ink-bright hover:border-signal hover:text-signal disabled:opacity-40"
                        >
                          {unblockingId === detection.id ? 'Unblocking…' : 'Unblock'}
                        </button>
                      )}
                    </td>
                  )}
                </tr>
                {isExpanded && (
                  <tr>
                    <td colSpan={onUnblock ? 4 : 3} className="p-0">
                      <DetailPanel detection={detection} />
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
