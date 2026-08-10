import { useCallback, useEffect, useRef, useState } from 'react'
import { getStats, listDetections, unblockDetection } from './api'
import { DetectionsChart } from './components/DetectionsChart'
import { DetectionTable } from './components/DetectionTable'
import { Sidebar, type Page } from './components/Sidebar'
import { SimulatePage } from './components/SimulatePage'
import { StatStrip } from './components/StatStrip'
import type { Detection, Stats } from './types'

const POLL_INTERVAL_MS = 3000

const PAGE_META: Record<Page, { title: string; description: string }> = {
  overview: {
    title: 'Overview',
    description: 'Detection volume and current status at a glance.',
  },
  monitoring: {
    title: 'Monitoring',
    description: 'Every flow the model and heuristic have scored, newest first.',
  },
  review: {
    title: 'Review queue',
    description: 'Auto-blocked IPs awaiting a human decision to unblock.',
  },
  simulate: {
    title: 'Simulate',
    description: 'Trigger a real attack in the isolated testbed and watch it get caught (or not).',
  },
}

function App() {
  const [page, setPage] = useState<Page>('overview')
  const [allDetections, setAllDetections] = useState<Detection[]>([])
  const [stats, setStats] = useState<Stats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [unblockingId, setUnblockingId] = useState<string | null>(null)
  const [newIds, setNewIds] = useState<Set<string>>(new Set())
  const knownIds = useRef<Set<string>>(new Set())

  const refresh = useCallback(async () => {
    try {
      const [detectionsResult, statsResult] = await Promise.all([listDetections(), getStats()])

      const freshlySeen = new Set(
        detectionsResult.map((d) => d.id).filter((id) => !knownIds.current.has(id)),
      )
      detectionsResult.forEach((d) => knownIds.current.add(d.id))

      setAllDetections(detectionsResult)
      setStats(statsResult)
      setNewIds(freshlySeen)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach the backend')
    }
  }, [])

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

  const blockedDetections = allDetections.filter((d) => d.blocked)
  const meta = PAGE_META[page]

  return (
    <div className="flex min-h-screen bg-graphite font-sans">
      <Sidebar active={page} onNavigate={setPage} reviewCount={blockedDetections.length} />

      <main className="flex-1 px-6 py-10 sm:px-8 lg:px-10">
        <div className="mx-auto max-w-4xl">
          <header className="mb-8">
            <h2 className="font-mono text-xl font-bold tracking-tight text-ink-bright">
              {meta.title}
            </h2>
            <p className="mt-1.5 text-sm text-ink-dim">{meta.description}</p>
          </header>

          {error && (
            <div className="mb-6 rounded-md border border-signal-dim bg-signal-dim/10 px-4 py-3 font-sans text-sm text-signal">
              {error}
            </div>
          )}

          {page === 'overview' && (
            <>
              <div className="mb-6">
                <DetectionsChart detections={allDetections} />
              </div>
              <StatStrip
                stats={[
                  { label: 'Total detections', value: stats?.total ?? 0 },
                  { label: 'Currently blocked', value: stats?.currently_blocked ?? 0, tone: 'signal' },
                  { label: 'Reviewed', value: stats?.reviewed ?? 0, tone: 'resolved' },
                ]}
              />
            </>
          )}

          {page === 'monitoring' && (
            <DetectionTable
              detections={allDetections}
              newIds={newIds}
              emptyMessage="No detections yet."
            />
          )}

          {page === 'review' && (
            <DetectionTable
              detections={blockedDetections}
              onUnblock={handleUnblock}
              unblockingId={unblockingId}
              newIds={newIds}
              emptyMessage="No IPs currently blocked."
            />
          )}

          {page === 'simulate' && <SimulatePage />}
        </div>
      </main>
    </div>
  )
}

export default App
