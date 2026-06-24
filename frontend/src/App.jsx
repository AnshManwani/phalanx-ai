import React, { useState, useCallback } from 'react'
import Header from './components/Header'
import InputForm from './components/InputForm'
import AgentActivity from './components/AgentActivity'
import ResultCard from './components/ResultCard'

const API_BASE = 'http://localhost:8000'

export default function App() {
  const [view, setView] = useState('input') // 'input' | 'analyzing' | 'result'
  const [agentStatuses, setAgentStatuses] = useState({})
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const handleSubmit = useCallback(async ({ input_type, content }) => {
    setView('analyzing');
    setAgentStatuses({
      orchestrator: { status: 'waiting', finding: '' },
      email_analyzer: { status: 'waiting', finding: '' },
      url_scanner: { status: 'waiting', finding: '' },
      risk_scorer: { status: 'waiting', finding: '' },
      report_generator: { status: 'waiting', finding: '' }
    });

    try {
      const response = await fetch(`${API_BASE}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input_type, content })
      });

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop(); // keep incomplete line in buffer

        for (const line of lines) {
          if (line.startsWith('data: ')) {
            try {
              const eventData = JSON.parse(line.slice(6));
              console.log('SSE:', eventData);

              if (eventData.agent) {
                // Show working immediately
                setAgentStatuses(prev => ({
                  ...prev,
                  [eventData.agent]: {
                    status: 'working',
                    finding: ''
                  }
                }));

                // Wait to show working animation
                await new Promise(r => setTimeout(r, 900));

                // Then mark done
                setAgentStatuses(prev => ({
                  ...prev,
                  [eventData.agent]: {
                    status: 'done',
                    finding: eventData.finding || ''
                  }
                }));

                await new Promise(r => setTimeout(r, 400));
              }

              if (
                eventData.type === 'complete' || 
                eventData.status === 'complete' ||
                eventData.agent === 'complete' ||
                eventData.event === 'complete'
              ) {
                await new Promise(r => setTimeout(r, 600));
                setResult(eventData.result || eventData.finding || eventData.data);
                setView('result');
              }

            } catch (e) {
              console.log('parse error', e);
            }
          }
        }
      }

      // After the while(true) loop ends:
      // Fallback — if stream ended but phase not changed yet
      await new Promise(r => setTimeout(r, 800));
      setView('result');
    } catch (err) {
      console.error('Analysis error:', err);
      setView('input');
    }
  }, [])

  const handleReset = useCallback(() => {
    setView('input')
    setResult(null)
    setError(null)
    setAgentStatuses({})
  }, [])

  return (
    <div className="min-h-screen bg-surface flex flex-col font-sans text-text">
      <Header />

      <main className="flex-1 w-full max-w-5xl mx-auto px-4 sm:px-6 md:px-8 py-16 pb-24 flex flex-col items-center">
        {/* Error Banner */}
        {error && (
          <div className="w-full max-w-2xl mb-8 bg-critical-bg border border-critical-border rounded-2xl p-5 flex items-start gap-4 animate-fade-in-up shadow-sm">
            <svg
              className="w-5 h-5 text-critical shrink-0 mt-0.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="12" cy="12" r="10" />
              <line x1="15" y1="9" x2="9" y2="15" />
              <line x1="9" y1="9" x2="15" y2="15" />
            </svg>
            <div className="flex-1">
              <h3 className="text-sm font-bold text-critical">
                Connection Error
              </h3>
              <p className="text-[14px] text-text-secondary mt-1 leading-relaxed">
                {error}
              </p>
              <p className="text-[13px] text-text-muted mt-3">
                Ensure backend is running:{' '}
                <code className="bg-white/60 px-1.5 py-0.5 rounded-md border border-critical-border/50 font-mono text-xs">
                  cd backend && python main.py
                </code>
              </p>
            </div>
            <button
              onClick={() => setError(null)}
              className="text-text-muted hover:text-text-secondary transition-colors rounded-full p-1 hover:bg-black/5"
            >
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <line x1="18" y1="6" x2="6" y2="18" />
                <line x1="6" y1="6" x2="18" y2="18" />
              </svg>
            </button>
          </div>
        )}

        {/* View Routing - all guaranteed to be centered in this column */}
        <div className="w-full flex justify-center">
          {view === 'input' && (
            <InputForm onSubmit={handleSubmit} isAnalyzing={false} />
          )}

          {view === 'analyzing' && (
            <div className="w-full max-w-2xl">
              <AgentActivity agentStatuses={agentStatuses} />
            </div>
          )}

          {view === 'result' && (
            <div className="w-full max-w-2xl">
              <ResultCard result={result} agentStatuses={agentStatuses} onReset={handleReset} />
            </div>
          )}
        </div>
      </main>

      {/* Footer */}
      <footer className="w-full border-t border-border py-8 text-center bg-surface mt-auto">
        <p className="text-[14px] font-medium text-text-muted">
          Phalanx AI
        </p>
        <p className="text-[13px] text-text-muted mt-1 opacity-80">
          Multi-Agent Defense. Zero Compromise.
        </p>
      </footer>
    </div>
  )
}
