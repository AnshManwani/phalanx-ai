import React from 'react'

const AGENTS = [
  {
    id: 'orchestrator',
    name: 'Orchestrator Agent',
    role: 'The Commander',
    icon: (
      <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="10" />
        <polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76" />
      </svg>
    ),
  },
  {
    id: 'email_analyzer',
    name: 'Email Analyzer Agent',
    role: 'The Scout',
    icon: (
      <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="11" cy="11" r="8" />
        <path d="m21 21-4.3-4.3" />
      </svg>
    ),
  },
  {
    id: 'url_scanner',
    name: 'URL Scanner Agent',
    role: 'The Ranger',
    icon: (
      <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
        <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
      </svg>
    ),
  },
  {
    id: 'risk_scorer',
    name: 'Risk Scoring Agent',
    role: 'The Strategist',
    icon: (
      <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 20V10" />
        <path d="M18 20V4" />
        <path d="M6 20v-4" />
      </svg>
    ),
  },
  {
    id: 'report_generator',
    name: 'Report Generator Agent',
    role: 'The Herald',
    icon: (
      <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
        <line x1="16" y1="13" x2="8" y2="13" />
        <line x1="16" y1="17" x2="8" y2="17" />
      </svg>
    ),
  },
]

export default function AgentActivity({ agentStatuses }) {
  const totalAgents = AGENTS.length
  const doneAgents = AGENTS.filter(
    (a) => agentStatuses[a.id]?.status === 'done'
  ).length
  const progressPercent = Math.round((doneAgents / totalAgents) * 100)
  const isConnecting = !Object.values(agentStatuses).some(
    (a) => a.status === 'working' || a.status === 'done'
  )

  return (
    <div className="mx-auto animate-fade-in max-w-[640px] pt-24">
      {/* ── Progress Bar ── */}
      <div className="mb-6">
        <div className="flex items-center justify-between mb-2">
          <span className="text-[13px] text-text-secondary">
            Analysis in Progress
          </span>
          <span className="text-[13px] text-text-secondary">
            {doneAgents}/{totalAgents} agents complete
          </span>
        </div>
        <div className="h-1 rounded-full bg-border overflow-hidden">
          <div
            className="h-full bg-primary rounded-full transition-[width] duration-500 ease-out"
            style={{ width: `${progressPercent}%` }}
          />
        </div>
      </div>

      {/* ── Connecting Status ── */}
      {isConnecting && (
        <div className="flex flex-row items-center gap-[8px] mb-[16px] text-[13px] text-[#2563EB]">
          <div className="w-[8px] h-[8px] rounded-full bg-[#2563EB]" style={{ animation: 'pulse 1.5s infinite' }} />
          <span>Connecting to agents...</span>
        </div>
      )}

      {/* ── Agent List ── */}
      <div className="flex flex-col gap-2">
        {AGENTS.map((agent) => {
          const status = agentStatuses[agent.id]?.status || 'waiting'
          const finding = agentStatuses[agent.id]?.finding || ''

          const isWorking = status === 'working'
          const isDone = status === 'done'
          const isWaiting = !isWorking && !isDone

          return (
            <div
              key={agent.id}
              id={`agent-card-${agent.id}`}
              className={`rounded-[10px] py-3.5 px-4 flex items-center gap-3 transition-all duration-300 ${
                isWorking
                  ? 'bg-primary-50 border border-primary-200 border-l-[3px] border-l-primary'
                  : isDone
                  ? 'bg-safe-bg border border-safe-border border-l-[3px] border-l-safe'
                  : 'bg-white border border-border'
              }`}
            >
              {/* Icon */}
              <div className="relative shrink-0">
                {isWorking && (
                  <div className="animate-spin-ring absolute -inset-1 rounded-full border-2 border-primary-200 border-t-primary" />
                )}
                <div
                  className={`w-9 h-9 rounded-full flex items-center justify-center shrink-0 relative ${
                    isWorking
                      ? 'bg-primary-100 text-primary'
                      : isDone
                      ? 'bg-safe-light text-safe'
                      : 'bg-surface-alt text-text-dim'
                  }`}
                >
                  {isDone ? (
                    <svg
                      className="w-[18px] h-[18px]"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2.5"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                  ) : (
                    agent.icon
                  )}
                </div>
              </div>

              {/* Content */}
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span
                    className={`text-sm transition-colors duration-300 ${
                      isWorking
                        ? 'font-semibold text-primary-dark'
                        : isDone
                        ? 'font-medium text-safe-dark'
                        : 'font-medium text-text-muted'
                    }`}
                  >
                    {agent.name}
                  </span>

                  {isWorking && (
                    <span className="text-xs text-primary bg-primary-100 rounded px-1.5 py-0.5">
                      {agent.role}
                    </span>
                  )}
                </div>

                {/* Status line */}
                {isWorking && (
                  <div className="flex items-center gap-1 mt-1">
                    <span className="text-xs text-primary">Analyzing</span>
                    <span className="animate-pulse-dot dot-1 w-[3px] h-[3px] rounded-full bg-primary inline-block" />
                    <span className="animate-pulse-dot dot-2 w-[3px] h-[3px] rounded-full bg-primary inline-block" />
                    <span className="animate-pulse-dot dot-3 w-[3px] h-[3px] rounded-full bg-primary inline-block" />
                  </div>
                )}

                {isDone && finding && (
                  <p className="text-[13px] text-text-secondary italic mt-0.5">
                    {finding}
                  </p>
                )}

                {isWaiting && (
                  <span className="text-xs text-text-dim">Waiting</span>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
