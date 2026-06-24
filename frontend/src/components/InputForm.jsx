import React, { useState } from 'react'

export default function InputForm({ onSubmit, isAnalyzing }) {
  const [activeTab, setActiveTab] = useState('email')
  const [emailContent, setEmailContent] = useState('')
  const [urlContent, setUrlContent] = useState('')

  const handleSubmit = (e) => {
    e.preventDefault()
    const content = activeTab === 'email' ? emailContent : urlContent
    if (!content.trim()) return
    onSubmit({ input_type: activeTab, content: content.trim() })
  }

  const sampleEmail = `From: security@paypa1-support.com
Subject: URGENT: Your Account Has Been Compromised!

Dear Valued Customer,

We have detected unauthorized access to your PayPal account. Your account has been temporarily suspended due to suspicious activity.

You must verify your identity immediately or your account will be permanently locked within 24 hours.

Click here to verify: http://paypa1-secure-login.com/verify/account?id=38291&token=x8k2m

Please also download and review the attached security report: security_update.exe

If you do not respond within 24 hours, your account will be permanently deleted.

Sincerely,
PayPal Security Team
support@paypa1.com`

  const sampleUrl = 'http://paypa1-secure-login.com/verify/account?id=38291&token=x8k2m'

  return (
    <div className="w-full flex flex-col items-center animate-fade-in-up">
      {/* ── Hero Section ── */}
      <div className="w-full text-center pt-16 pb-12">
        {/* Pill badge */}
        <div className="flex justify-center mb-8">
          <div className="inline-flex items-center gap-2.5 text-[13px] font-semibold text-primary bg-primary-light border border-primary/20 rounded-full px-4 py-1.5 shadow-sm shadow-primary/5">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-primary"></span>
            </span>
            Multi-Agent AI Defense System
          </div>
        </div>

        {/* Main heading */}
        <h1 className="text-text text-[clamp(40px,6vw,64px)] font-black tracking-tight leading-[1.05] mb-6 drop-shadow-sm">
          Detect Phishing.<br />
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-text to-text-secondary">
            Before It Detects You.
          </span>
        </h1>

        {/* Subtext */}
        <p className="text-text-secondary mx-auto text-[19px] font-medium max-w-[540px] leading-relaxed">
          Five specialized AI agents working in tight formation to analyze emails and URLs in real time. Zero compromise.
        </p>
      </div>

      {/* ── Input Card ── */}
      <div className="w-full max-w-[680px] bg-white rounded-[24px] border border-border shadow-lg shadow-slate-200/50 p-2 sm:p-3 relative overflow-hidden">
        {/* Inner subtle border effect */}
        <div className="absolute inset-0 border border-white rounded-[24px] pointer-events-none"></div>
        
        {/* Tab switcher */}
        <div className="bg-surface-hover rounded-[18px] p-1.5 flex mb-4 border border-border/50 relative z-10">
          <button
            type="button"
            onClick={() => setActiveTab('email')}
            className={`flex-1 flex items-center justify-center gap-2 h-11 rounded-[14px] text-[14px] transition-all duration-200 ${
              activeTab === 'email'
                ? 'font-semibold text-text bg-white shadow-sm ring-1 ring-black/5'
                : 'font-medium text-text-secondary hover:text-text hover:bg-black/[0.02]'
            }`}
          >
            <svg
              className="w-4 h-4"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="2" y="4" width="20" height="16" rx="2" />
              <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
            </svg>
            Email Analysis
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('url')}
            className={`flex-1 flex items-center justify-center gap-2 h-11 rounded-[14px] text-[14px] transition-all duration-200 ${
              activeTab === 'url'
                ? 'font-semibold text-text bg-white shadow-sm ring-1 ring-black/5'
                : 'font-medium text-text-secondary hover:text-text hover:bg-black/[0.02]'
            }`}
          >
            <svg
              className="w-4 h-4"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
            </svg>
            URL Scanner
          </button>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="px-1 pb-1 relative z-10">
          {activeTab === 'email' ? (
            <div className="flex flex-col">
              <textarea
                value={emailContent}
                onChange={(e) => setEmailContent(e.target.value)}
                placeholder="Paste the suspicious email contents here..."
                className="w-full focus-ring resize-vertical border border-border rounded-[16px] p-5 text-[15px] min-h-[180px] text-text font-sans leading-relaxed outline-none shadow-inner shadow-slate-100/50 bg-white"
              />
            </div>
          ) : (
            <div className="flex flex-col">
              <div className="relative flex items-center">
                <div className="absolute left-5 text-text-muted flex items-center justify-center">
                  <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="11" cy="11" r="8" />
                    <line x1="21" y1="21" x2="16.65" y2="16.65" />
                  </svg>
                </div>
                <input
                  type="text"
                  value={urlContent}
                  onChange={(e) => setUrlContent(e.target.value)}
                  placeholder="https://suspicious-website.com..."
                  className="w-full focus-ring h-14 border border-border rounded-[16px] pl-12 pr-5 text-[15px] text-text font-sans outline-none shadow-inner shadow-slate-100/50 bg-white"
                />
              </div>
            </div>
          )}

          {/* Analyze Button */}
          <button
            type="submit"
            disabled={
              isAnalyzing ||
              !(activeTab === 'email'
                ? emailContent.trim()
                : urlContent.trim())
            }
            className={`w-full h-[52px] rounded-[14px] text-[15px] font-bold mt-4 transition-all duration-200 flex items-center justify-center gap-2.5 shadow-md ${
              isAnalyzing || !(activeTab === 'email' ? emailContent.trim() : urlContent.trim())
                ? 'bg-[#2563EB] text-white cursor-not-allowed'
                : 'bg-[#2563EB] hover:bg-[#1D4ED8] text-white hover:shadow-lg hover:-translate-y-0.5 cursor-pointer'
            }`}
          >
            {isAnalyzing ? (
              <>
                <svg className="w-5 h-5 animate-spin-slow" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <circle cx="12" cy="12" r="10" className="opacity-25" />
                  <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" className="opacity-75" />
                </svg>
                Deploying Phalanx Formation...
              </>
            ) : (
              <>
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
                Analyze Threat
              </>
            )}
          </button>
        </form>
      </div>

      {/* ── Feature Cards ── */}
      <div className="w-full max-w-[880px] grid grid-cols-1 md:grid-cols-3 gap-6 mt-20 mb-8 px-4 sm:px-0">
        {[
          {
            icon: (
              <svg className="w-6 h-6 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
                <circle cx="9" cy="7" r="4" />
                <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
                <path d="M16 3.13a4 4 0 0 1 0 7.75" />
              </svg>
            ),
            title: '5 Specialized Agents',
            desc: 'A coordinated intelligence team working in tandem to detect subtle phishing indicators.',
          },
          {
            icon: (
              <svg className="w-6 h-6 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
              </svg>
            ),
            title: 'Real-Time Telemetry',
            desc: 'Watch the Phalanx agents securely analyze inputs live and stream actionable results.',
          },
          {
            icon: (
              <svg className="w-6 h-6 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <polyline points="9 12 12 15 16 10" />
              </svg>
            ),
            title: 'Instant Protection',
            desc: 'Actionable intelligence and guided next steps delivered immediately upon completion.',
          },
        ].map((feature, i) => (
          <div
            key={i}
            className="bg-white border border-border rounded-[20px] p-7 shadow-sm hover:shadow-md transition-shadow duration-300 flex flex-col items-center text-center group"
          >
            <div className="w-12 h-12 rounded-[14px] bg-primary-light flex items-center justify-center mb-5 group-hover:scale-110 transition-transform duration-300">
              {feature.icon}
            </div>
            <h3 className="text-[16px] font-bold text-text mb-2 tracking-tight">
              {feature.title}
            </h3>
            <p className="text-[14px] text-text-secondary leading-relaxed">
              {feature.desc}
            </p>
          </div>
        ))}
      </div>
    </div>
  )
}
