import React from 'react'

export default function Header() {
  return (
    <header className="sticky top-0 z-50 w-full bg-white/80 backdrop-blur-xl border-b border-border transition-all duration-300">
      <div className="w-full max-w-5xl mx-auto px-6 h-[72px] flex items-center justify-between">
        {/* Left: Logo + Name */}
        <div className="flex items-center gap-3 cursor-pointer group">
          <div className="w-10 h-10 rounded-xl bg-primary flex items-center justify-center shadow-md shadow-primary/20 transition-transform duration-300 group-hover:scale-105">
            <svg
              className="w-5 h-5 text-white"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </div>
          <div className="flex flex-col">
            <span className="text-[17px] font-extrabold text-text tracking-tight leading-none">
              Phalanx AI
            </span>
            <span className="text-[12px] font-medium text-primary mt-1 leading-none tracking-wide">
              SECURITY
            </span>
          </div>
        </div>

      </div>
    </header>
  )
}
