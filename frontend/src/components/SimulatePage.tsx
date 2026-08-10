import { useState } from 'react'
import { simulateAttack, type SimulateResult } from '../api'

interface AttackOption {
  id: string
  label: string
  description: string
  expectedCatch: string
}

const ATTACKS: AttackOption[] = [
  {
    id: 'port_scan',
    label: 'Port scan',
    description: 'nmap SYN scan across ports 1-1000.',
    expectedCatch: 'Port-scan heuristic (many distinct ports, one source)',
  },
  {
    id: 'dos_flood',
    label: 'Throttled DoS flood',
    description: 'hping3 SYN flood, single port, capped rate -- built to test the ML model in isolation.',
    expectedCatch: 'ML model (high packet count, lopsided SYN/ACK ratio)',
  },
  {
    id: 'syn_flood',
    label: 'Uncapped SYN flood',
    description: 'hping3 --flood, ~15s, millions of packets -- exceeds what the capture pipeline can process.',
    expectedCatch: 'Likely none (documented capture-buffer limitation)',
  },
  {
    id: 'brute_force',
    label: 'SSH brute force',
    description: 'hydra against the demo SSH account, weak-password wordlist.',
    expectedCatch: 'ML model, if traffic reaches it',
  },
]

export function SimulatePage() {
  const [runningId, setRunningId] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, SimulateResult | { error: string }>>({})

  async function handleRun(id: string) {
    setRunningId(id)
    try {
      const result = await simulateAttack(id)
      setResults((prev) => ({ ...prev, [id]: result }))
    } catch (err) {
      setResults((prev) => ({
        ...prev,
        [id]: { error: err instanceof Error ? err.message : 'Request failed' },
      }))
    } finally {
      setRunningId(null)
    }
  }

  return (
    <div className="space-y-4">
      <p className="rounded-md border border-hairline bg-panel px-4 py-3 font-sans text-sm text-ink-dim">
        Runs entirely inside the isolated Docker testbed, against the victim container only.
        After running, check <span className="text-ink-bright">Monitoring</span> or{' '}
        <span className="text-ink-bright">Review queue</span> to see whether the IDS caught it.
      </p>

      {ATTACKS.map((attack) => {
        const result = results[attack.id]
        const isRunning = runningId === attack.id
        return (
          <div key={attack.id} className="rounded-md border border-hairline bg-panel p-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h3 className="font-mono text-sm font-semibold text-ink-bright">{attack.label}</h3>
                <p className="mt-1 font-sans text-xs text-ink-dim">{attack.description}</p>
                <p className="mt-1 font-mono text-[11px] text-ink-dim">
                  expected: <span className="text-signal">{attack.expectedCatch}</span>
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleRun(attack.id)}
                disabled={runningId !== null}
                className="shrink-0 rounded border border-hairline px-3 py-1.5 font-mono text-xs font-medium text-ink-bright hover:border-signal hover:text-signal disabled:opacity-40"
              >
                {isRunning ? 'Running…' : 'Run'}
              </button>
            </div>

            {result && (
              <div className="mt-3 rounded border border-hairline bg-graphite/60 p-3">
                {'error' in result ? (
                  <p className="font-mono text-xs text-signal">{result.error}</p>
                ) : (
                  <>
                    <p className="font-mono text-[11px] text-ink-dim">
                      exit code {result.returncode}
                    </p>
                    <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-ink">
                      {result.stdout || result.stderr || '(no output)'}
                    </pre>
                  </>
                )}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
