import { useMemo, useState } from 'react'
import type { Detection } from '../types'

// Categorical pair for detection TYPE identity -- deliberately distinct from
// the amber/cyan STATUS colors used elsewhere (blocked/reviewed), since a
// status color must never double as a series identity. Validated via
// dataviz's validate_palette.js against the graphite dark surface:
// lightness band, chroma floor, CVD separation, and contrast all pass.
// (Defined once in index.css as --color-cat-ml/--color-cat-scan; read here
// as literal hex too since SVG fill doesn't always resolve var() in every
// export context.)
const ML_COLOR = '#786FE0'
const SCAN_COLOR = '#E0567F'

const BUCKET_MINUTES = 1
const BUCKET_COUNT = 15
const CHART_HEIGHT = 140
const BAR_MAX_WIDTH = 20

interface Bucket {
  start: Date
  ml: number
  scan: number
}

function buildBuckets(detections: Detection[]): Bucket[] {
  const bucketMs = BUCKET_MINUTES * 60_000
  const nowBucketStart = Math.floor(Date.now() / bucketMs) * bucketMs

  const buckets: Bucket[] = Array.from({ length: BUCKET_COUNT }, (_, i) => ({
    start: new Date(nowBucketStart - (BUCKET_COUNT - 1 - i) * bucketMs),
    ml: 0,
    scan: 0,
  }))
  const firstBucketMs = buckets[0].start.getTime()

  for (const d of detections) {
    const t = new Date(d.detected_at).getTime()
    const idx = Math.floor((t - firstBucketMs) / bucketMs)
    if (idx < 0 || idx >= buckets.length) continue
    if (d.detection_type === 'ml_model') buckets[idx].ml += 1
    else buckets[idx].scan += 1
  }
  return buckets
}

function formatBucketLabel(d: Date): string {
  return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' })
}

export function DetectionsChart({ detections }: { detections: Detection[] }) {
  const [hovered, setHovered] = useState<number | null>(null)
  const buckets = useMemo(() => buildBuckets(detections), [detections])

  const maxTotal = Math.max(1, ...buckets.map((b) => b.ml + b.scan))
  const plotHeight = CHART_HEIGHT - 24 // leave room for the axis labels
  const gap = 2

  const barSlotWidth = 100 / BUCKET_COUNT
  const barWidth = Math.min(BAR_MAX_WIDTH, barSlotWidth * 0.6)

  return (
    <div className="rounded-md border border-hairline bg-panel p-4">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="font-sans text-xs font-medium uppercase tracking-wider text-ink-dim">
          Detections over time
        </h2>
        <div className="flex items-center gap-4 font-sans text-xs text-ink-dim">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3" style={{ backgroundColor: ML_COLOR }} />
            ML model
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3" style={{ backgroundColor: SCAN_COLOR }} />
            Port-scan heuristic
          </span>
        </div>
      </div>

      <div className="relative">
        <svg
          viewBox={`0 0 100 ${CHART_HEIGHT}`}
          preserveAspectRatio="none"
          className="h-[140px] w-full overflow-visible"
        >
          {/* Gridlines: recessive hairlines at 0/50/100% */}
          {[0, 0.5, 1].map((f) => (
            <line
              key={f}
              x1={0}
              x2={100}
              y1={plotHeight - plotHeight * f}
              y2={plotHeight - plotHeight * f}
              stroke="#232a38"
              strokeWidth={0.5}
              vectorEffect="non-scaling-stroke"
            />
          ))}

          {buckets.map((bucket, i) => {
            const total = bucket.ml + bucket.scan
            const x = i * barSlotWidth + (barSlotWidth - barWidth) / 2
            const mlHeight = (bucket.ml / maxTotal) * plotHeight
            const scanHeight = (bucket.scan / maxTotal) * plotHeight
            const isHovered = hovered === i

            return (
              <g
                key={i}
                onPointerEnter={() => setHovered(i)}
                onPointerLeave={() => setHovered((h) => (h === i ? null : h))}
                style={{ cursor: total > 0 ? 'pointer' : 'default' }}
              >
                {/* transparent hit area, taller than the visible bars */}
                <rect
                  x={i * barSlotWidth}
                  y={0}
                  width={barSlotWidth}
                  height={plotHeight}
                  fill="transparent"
                />
                {scanHeight > 0 && (
                  <rect
                    x={x}
                    y={plotHeight - scanHeight}
                    width={barWidth}
                    height={Math.max(0, scanHeight - (mlHeight > 0 ? gap / 2 : 0))}
                    rx={2}
                    fill={SCAN_COLOR}
                    opacity={isHovered ? 1 : 0.9}
                  />
                )}
                {mlHeight > 0 && (
                  <rect
                    x={x}
                    y={plotHeight - scanHeight - mlHeight + (scanHeight > 0 ? gap / 2 : 0)}
                    width={barWidth}
                    height={Math.max(0, mlHeight - (scanHeight > 0 ? gap / 2 : 0))}
                    rx={2}
                    fill={ML_COLOR}
                    opacity={isHovered ? 1 : 0.9}
                  />
                )}
              </g>
            )
          })}
        </svg>

        {hovered !== null && (
          <div
            className="pointer-events-none absolute top-0 z-10 -translate-x-1/2 rounded border border-hairline bg-graphite px-2.5 py-1.5 font-sans text-xs shadow-lg"
            style={{ left: `${(hovered + 0.5) * barSlotWidth}%` }}
          >
            <div className="mb-1 font-mono text-ink-dim">{formatBucketLabel(buckets[hovered].start)}</div>
            <div className="flex items-center gap-1.5 text-ink-bright">
              <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: ML_COLOR }} />
              ML model: <span className="font-semibold tabular-nums">{buckets[hovered].ml}</span>
            </div>
            <div className="flex items-center gap-1.5 text-ink-bright">
              <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: SCAN_COLOR }} />
              Port scan: <span className="font-semibold tabular-nums">{buckets[hovered].scan}</span>
            </div>
          </div>
        )}
      </div>

      <div className="mt-1 flex justify-between font-mono text-[10px] text-ink-dim">
        <span>{formatBucketLabel(buckets[0].start)}</span>
        <span>{formatBucketLabel(buckets[buckets.length - 1].start)}</span>
      </div>
    </div>
  )
}
