import { useCallback, useEffect, useRef, useState } from 'react'
import { getStats, listDetections, unblockDetection } from './api'
import { DetectionsChart } from './components/DetectionsChart'
import { DetectionTable } from './components/DetectionTable'
import { StatStrip } from './components/StatStrip'
import type { Detection, Stats } from './types'

const POLL_INTERVAL_MS = 3000

type Tab = 'live' | 'review'

function App() {
  const [tab, setTab] = useState<Tab>('live')
  const [detections, setDetections] = useState<Detection[]>([])
  const [allDetections, setAllDetections] = useState<Detection[]>([])
  const [stats, setStats] = useState<Stats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [unblockingId, setUnblockingId] = useState<string | null>(null)
  const [newIds, setNewIds] = useState<Set<string>>(new Set())
  const knownIds = useRef<Set<string>>(new Set())

  const refresh = useCallback(async () => {
    try {
      const blocked = tab === 'review' ? true : undefined
      const [detectionsResult, allResult, statsResult] = await Promise.all([
        listDetections(blocked),
        tab === 'review' ? listDetections() : Promise.resolve(null),
        getStats(),
      ])
      const fullList = allResult ?? detectionsResult

      const freshlySeen = new Set(
        fullList.map((d) => d.id).filter((id) => !knownIds.current.has(id)),
      )
      fullList.forEach((d) => knownIds.current.add(d.id))

      setDetections(detectionsResult)
      setAllDetections(fullList)
      setStats(statsResult)
      setNewIds(freshlySeen)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach the backend')
    }
  }, [tab])

  useEffect(() => {
    refresh()
    const interval = setInterval(refresh, POLL_INTERVAL_MS)
    return () => clearInterval(interval)
  }, [refresh])

  async function handleUnblock(id: string) {
    setUnblockingId(id)
    try {
      await unblockDetection(id)
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unblock failed')
    } finally {
      setUnblockingId(null)
    }
  }

  return (
    <div className="min-h-screen bg-graphite font-sans">
      <div className="mx-auto max-w-5xl px-4 py-10 sm:px-6 lg:px-8">
        <header className="mb-8 flex items-start justify-between">
          <div>
            <h1 className="font-mono text-2xl font-bold tracking-tight text-ink-bright">
              IDS Review
            </h1>
            <p className="mt-1.5 text-sm text-ink-dim">
              Live traffic classification and auto-blocked IPs awaiting review.
            </p>
          </div>
          <div className="mt-1 flex items-center gap-2 font-mono text-xs font-medium uppercase tracking-wider text-resolved">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-[pulse-dot_2s_ease-in-out_infinite] rounded-full bg-resolved" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-resolved" />
            </span>
            Monitoring
          </div>
        </header>

        {error && (
          <div className="mb-6 rounded-md border border-signal-dim bg-signal-dim/10 px-4 py-3 font-sans text-sm text-signal">
            {error}
          </div>
        )}

        <div className="mb-6">
          <DetectionsChart detections={allDetections} />
        </div>

        <div className="mb-6">
          <StatStrip
            stats={[
              { label: 'Total detections', value: stats?.total ?? 0 },
              { label: 'Currently blocked', value: stats?.currently_blocked ?? 0, tone: 'signal' },
              { label: 'Reviewed', value: stats?.reviewed ?? 0, tone: 'resolved' },
            ]}
          />
        </div>

        <div className="mb-4 flex gap-1 border-b border-hairline">
          {(['live', 'review'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`-mb-px border-b-2 px-4 py-2 font-mono text-xs font-medium uppercase tracking-wider transition-colors ${
                tab === t
                  ? 'border-signal text-ink-bright'
                  : 'border-transparent text-ink-dim hover:text-ink'
              }`}
            >
              {t === 'live' ? 'Live feed' : 'Review queue'}
            </button>
          ))}
        </div>

        {tab === 'live' ? (
          <DetectionTable
            detections={detections}
            newIds={newIds}
            emptyMessage="No detections yet."
          />
        ) : (
          <DetectionTable
            detections={detections}
            onUnblock={handleUnblock}
            unblockingId={unblockingId}
            newIds={newIds}
            emptyMessage="No IPs currently blocked."
          />
        )}
      </div>
    </div>
  )
}

export default App
