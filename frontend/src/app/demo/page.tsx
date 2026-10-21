'use client'

import { useEffect, useState } from 'react'
import Link from 'next/link'
import { getDemoScenarios, getDemoScenario, getDemoArtifactUrl, type DemoScenario } from '@/lib/api'
import { TerminalPanel } from '@/components/TerminalPanel'
import { FindingCard } from '@/components/FindingCard'
import { ScanSummaryBar } from '@/components/ScanSummaryBar'
import { SeverityBadge } from '@/components/SeverityBadge'
import { formatDate } from '@/lib/utils'

export default function DemoPage() {
  const [scenarios, setScenarios] = useState<DemoScenario[]>([])
  const [selected, setSelected] = useState<string>('')
  const [scenario, setScenario] = useState<DemoScenario | null>(null)
  const [loading, setLoading] = useState(true)
  const [scenarioLoading, setScenarioLoading] = useState(false)
  const [activeTab, setActiveTab] = useState<'json' | 'csv'>('json')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    getDemoScenarios()
      .then(data => {
        setScenarios(data.scenarios)
        if (data.scenarios.length > 0) {
          setSelected(data.scenarios[0].slug)
        }
      })
      .catch(() => setError('Could not load demo scenarios.'))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    if (!selected) return
    setScenarioLoading(true)
    getDemoScenario(selected)
      .then(data => {
        setScenario(data)
        // Default to json tab if json available, else csv
        if (data.json_content) setActiveTab('json')
        else if (data.csv_content) setActiveTab('csv')
      })
      .catch(() => setError('Could not load demo scenario.'))
      .finally(() => setScenarioLoading(false))
  }, [selected])

  return (
    <main className="max-w-6xl mx-auto px-4 py-8">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center gap-2 mb-2">
          <span className="text-xs font-mono text-cyan-500 border border-cyan-800 bg-cyan-950/30 px-2 py-0.5 rounded">
            CAPTURED DEMO
          </span>
          <span className="text-xs text-gray-500">Read-only · No live scan is triggered by this page</span>
        </div>
        <h1 className="text-3xl font-bold text-white mb-2">Demo Lab</h1>
        <p className="text-gray-400 max-w-2xl">
          Explore real terminal commands and their actual captured outputs from genuine SentinelScan runs.
          Select a scenario below to see the exact command, the original terminal output, and the generated reports.
        </p>
        <div className="mt-4 p-3 rounded-lg bg-yellow-950/30 border border-yellow-800/50">
          <p className="text-yellow-400 text-sm">
            ⚠️ All content on this page is from <strong>captured demo runs</strong> — not freshly generated scans.
            Timestamps, IPs, and findings reflect the state of example.com at the time of capture.
            To run a live scan, visit the{' '}
            <Link href="/scan" className="underline hover:text-yellow-300">Scan Workspace</Link>.
          </p>
        </div>
      </div>

      {loading && (
        <div className="text-gray-400 font-mono text-sm">Loading scenarios…</div>
      )}

      {error && (
        <div className="p-4 rounded-lg bg-red-950/30 border border-red-800 text-red-400">{error}</div>
      )}

      {!loading && !error && (
        <div className="flex gap-6 flex-col lg:flex-row">
          {/* Scenario selector */}
          <aside className="lg:w-64 flex-shrink-0">
            <h2 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3">Scenarios</h2>
            <nav className="space-y-1">
              {scenarios.map(s => (
                <button
                  key={s.slug}
                  onClick={() => setSelected(s.slug)}
                  className={`w-full text-left px-3 py-2.5 rounded-lg text-sm transition-colors ${
                    selected === s.slug
                      ? 'bg-cyan-950/50 border border-cyan-800 text-cyan-300'
                      : 'text-gray-400 hover:bg-gray-800 hover:text-gray-200 border border-transparent'
                  }`}
                >
                  <div className="font-medium">{s.title}</div>
                  <div className="text-xs opacity-70 mt-0.5 font-mono truncate">{s.command}</div>
                </button>
              ))}
            </nav>
          </aside>

          {/* Main content */}
          <div className="flex-1 min-w-0">
            {scenarioLoading ? (
              <div className="text-gray-400 font-mono text-sm">Loading scenario…</div>
            ) : scenario ? (
              <div className="space-y-6">
                {/* Scenario header */}
                <div className="bg-gray-900 border border-gray-800 rounded-lg p-5">
                  <div className="flex items-start justify-between gap-4 flex-wrap">
                    <div>
                      <h2 className="text-xl font-bold text-white">{scenario.title}</h2>
                      <p className="text-gray-400 text-sm mt-1">{scenario.description}</p>
                    </div>
                    <div className="text-right text-xs text-gray-500 shrink-0">
                      <div>Target: <span className="text-gray-300">{scenario.target}</span></div>
                      <div>Captured: <span className="text-gray-300">{formatDate(scenario.captured_at)}</span></div>
                    </div>
                  </div>
                  {scenario.note && (
                    <div className="mt-3 p-2 rounded bg-yellow-950/30 border border-yellow-800/40 text-yellow-400 text-xs">
                      Note: {scenario.note}
                    </div>
                  )}
                </div>

                {/* Terminal command */}
                <div>
                  <h3 className="text-sm font-semibold text-gray-400 mb-2 uppercase tracking-wider">Command</h3>
                  <TerminalPanel
                    label="INPUT"
                    content={scenario.command}
                    onCopy={() => navigator.clipboard.writeText(scenario.command)}
                    maxHeight="80px"
                  />
                </div>

                {/* Findings summary (from JSON artifact) */}
                {(() => {
                  // json_content is Record<string,unknown>; cast to access findings safely
                  const jc = scenario.json_content as { findings?: import('@/lib/api').Finding[]; meta?: unknown } | undefined
                  if (!jc?.findings) return null
                  return (
                    <div>
                      <h3 className="text-sm font-semibold text-gray-400 mb-3 uppercase tracking-wider">
                        Findings Summary
                      </h3>
                      <ScanSummaryBar findings={jc.findings} />
                    </div>
                  )
                })()}

                {/* Report preview tabs */}
                <div>
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="text-sm font-semibold text-gray-400 uppercase tracking-wider">Report Preview</h3>
                    <div className="flex gap-2">
                      {scenario.json_content && (
                        <button
                          onClick={() => setActiveTab('json')}
                          className={`px-3 py-1 text-xs rounded font-mono transition-colors ${
                            activeTab === 'json'
                              ? 'bg-cyan-900 text-cyan-300 border border-cyan-700'
                              : 'text-gray-500 hover:text-gray-300 border border-gray-700'
                          }`}
                        >
                          JSON
                        </button>
                      )}
                      {scenario.csv_content && (
                        <button
                          onClick={() => setActiveTab('csv')}
                          className={`px-3 py-1 text-xs rounded font-mono transition-colors ${
                            activeTab === 'csv'
                              ? 'bg-cyan-900 text-cyan-300 border border-cyan-700'
                              : 'text-gray-500 hover:text-gray-300 border border-gray-700'
                          }`}
                        >
                          CSV
                        </button>
                      )}
                    </div>
                  </div>

                  {activeTab === 'json' && scenario.json_content && (
                    <TerminalPanel
                      label="OUTPUT — report.json"
                      content={JSON.stringify(scenario.json_content, null, 2)}
                      onCopy={() => navigator.clipboard.writeText(JSON.stringify(scenario.json_content, null, 2))}
                      maxHeight="500px"
                    />
                  )}
                  {activeTab === 'csv' && scenario.csv_content && (
                    <TerminalPanel
                      label="OUTPUT — report.csv"
                      content={scenario.csv_content}
                      onCopy={() => navigator.clipboard.writeText(scenario.csv_content!)}
                      maxHeight="500px"
                    />
                  )}

                  {/* Download captured artifacts */}
                  <div className="mt-3 flex flex-wrap gap-2">
                    {scenario.artifacts.json && !scenario.json_missing && (
                      <a
                        href={getDemoArtifactUrl(scenario.artifacts.json)}
                        download={scenario.artifacts.json}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded bg-gray-800 text-gray-300 border border-gray-700 hover:bg-gray-700 transition-colors"
                      >
                        ↓ Download captured JSON
                      </a>
                    )}
                    {scenario.artifacts.csv && !scenario.csv_missing && (
                      <a
                        href={getDemoArtifactUrl(scenario.artifacts.csv)}
                        download={scenario.artifacts.csv}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded bg-gray-800 text-gray-300 border border-gray-700 hover:bg-gray-700 transition-colors"
                      >
                        ↓ Download captured CSV
                      </a>
                    )}
                  </div>
                </div>

                {/* Individual findings */}
                {(() => {
                  const jc = scenario.json_content as { findings?: import('@/lib/api').Finding[] } | undefined
                  if (!jc?.findings?.length) return null
                  return (
                    <div>
                      <h3 className="text-sm font-semibold text-gray-400 mb-3 uppercase tracking-wider">
                        Findings Detail ({jc.findings.length} findings)
                      </h3>
                      <div className="space-y-3">
                        {jc.findings.map((f) => (
                          <FindingCard key={f.id} finding={f} />
                        ))}
                      </div>
                    </div>
                  )
                })()}

                {/* CTA */}
                <div className="bg-cyan-950/20 border border-cyan-800/40 rounded-lg p-5">
                  <h3 className="text-white font-semibold mb-1">Ready to scan your own site?</h3>
                  <p className="text-gray-400 text-sm mb-3">
                    Run a live scan in the Scan Workspace. Only scan websites you own or are authorized to test.
                  </p>
                  <Link
                    href="/scan"
                    className="inline-flex items-center gap-2 px-4 py-2 rounded bg-cyan-700 hover:bg-cyan-600 text-white text-sm font-medium transition-colors"
                  >
                    Go to Scan Workspace →
                  </Link>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </main>
  )
}
