interface Stat {
  label: string
  value: number
  tone?: 'default' | 'signal' | 'resolved'
}

const toneClasses: Record<NonNullable<Stat['tone']>, string> = {
  default: 'text-ink-bright',
  signal: 'text-signal',
  resolved: 'text-resolved',
}

export function StatStrip({ stats }: { stats: Stat[] }) {
  return (
    <div className="grid grid-cols-3 rounded-md border border-hairline bg-panel overflow-hidden">
      {stats.map((stat, i) => (
        <div
          key={stat.label}
          className={`px-5 py-4 ${i > 0 ? 'border-l border-hairline' : ''}`}
        >
          <div className="font-sans text-[11px] font-medium uppercase tracking-wider text-ink-dim">
            {stat.label}
          </div>
          <div
            className={`mt-1 font-mono text-3xl font-semibold tabular-nums ${toneClasses[stat.tone ?? 'default']}`}
          >
            {stat.value}
          </div>
        </div>
      ))}
    </div>
  )
}
