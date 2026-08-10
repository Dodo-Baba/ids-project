export type Page = 'overview' | 'monitoring' | 'review' | 'simulate'

interface NavItem {
  id: Page
  label: string
  hint: string
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', hint: 'Stats + activity' },
  { id: 'monitoring', label: 'Monitoring', hint: 'Live traffic feed' },
  { id: 'review', label: 'Review queue', hint: 'Unblock IPs' },
  { id: 'simulate', label: 'Simulate', hint: 'Trigger test attacks' },
]

interface SidebarProps {
  active: Page
  onNavigate: (page: Page) => void
  reviewCount: number
}

export function Sidebar({ active, onNavigate, reviewCount }: SidebarProps) {
  return (
    <aside className="flex w-56 shrink-0 flex-col border-r border-hairline bg-panel">
      <div className="border-b border-hairline px-5 py-5">
        <h1 className="font-mono text-lg font-bold tracking-tight text-ink-bright">IDS Review</h1>
        <div className="mt-2 flex items-center gap-2 font-mono text-[11px] font-medium uppercase tracking-wider text-resolved">
          <span className="relative flex h-1.5 w-1.5">
            <span className="absolute inline-flex h-full w-full animate-[pulse-dot_2s_ease-in-out_infinite] rounded-full bg-resolved" />
            <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-resolved" />
          </span>
          Monitoring
        </div>
      </div>

      <nav className="flex-1 px-2 py-3">
        {NAV_ITEMS.map((item) => {
          const isActive = active === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              className={`group mb-1 flex w-full items-center justify-between rounded px-3 py-2.5 text-left transition-colors ${
                isActive ? 'bg-white/[0.04]' : 'hover:bg-white/[0.02]'
              }`}
            >
              <span>
                <span
                  className={`block font-mono text-sm font-medium ${
                    isActive ? 'text-signal' : 'text-ink group-hover:text-ink-bright'
                  }`}
                >
                  {item.label}
                </span>
                <span className="block font-sans text-[11px] text-ink-dim">{item.hint}</span>
              </span>
              {item.id === 'review' && reviewCount > 0 && (
                <span className="rounded-full bg-signal-dim px-1.5 py-0.5 font-mono text-[10px] font-semibold text-signal">
                  {reviewCount}
                </span>
              )}
            </button>
          )
        })}
      </nav>

      <div className="border-t border-hairline px-5 py-4 font-sans text-[11px] text-ink-dim">
        ML model + port-scan heuristic
      </div>
    </aside>
  )
}
