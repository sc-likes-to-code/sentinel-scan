'use client'

import { useState } from 'react'

interface TerminalPanelProps {
  label: string
  content: string
  language?: string
  onCopy?: () => void
  maxHeight?: string
}

export function TerminalPanel({
  label,
  content,
  language,
  onCopy,
  maxHeight = '400px',
}: TerminalPanelProps) {
  const [copied, setCopied] = useState(false)

  function handleCopy() {
    navigator.clipboard.writeText(content).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
    if (onCopy) onCopy()
  }

  return (
    <div className="rounded-lg border border-gray-800 bg-black overflow-hidden font-mono text-sm">
      {/* Top bar */}
      <div className="flex items-center justify-between px-4 py-2 bg-gray-900 border-b border-gray-800">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-cyan-400 tracking-widest uppercase">
            {label}
          </span>
          {language && (
            <span className="text-xs text-gray-500 border border-gray-700 rounded px-1.5 py-0.5">
              {language}
            </span>
          )}
        </div>
        {onCopy !== undefined && (
          <button
            onClick={handleCopy}
            className="text-xs text-gray-400 hover:text-cyan-400 transition-colors px-2 py-1 rounded hover:bg-gray-800"
          >
            {copied ? 'Copied!' : 'Copy'}
          </button>
        )}
      </div>

      {/* Content */}
      <div style={{ maxHeight }} className="overflow-y-auto">
        <pre className="p-4 text-green-400 whitespace-pre-wrap break-all leading-relaxed text-xs">
          {content}
        </pre>
      </div>
    </div>
  )
}
