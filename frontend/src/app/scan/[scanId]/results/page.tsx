'use client';

import { Suspense, useEffect, useState, useCallback } from 'react';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { getScan, getReportUrl, Finding, ScanRecord } from '@/lib/api';
import { FindingCard } from '@/components/FindingCard';
import { ScanSummaryBar } from '@/components/ScanSummaryBar';

const SEVERITY_ORDER: Finding['severity'][] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
];

function groupBySeverity(findings: Finding[]): Record<string, Finding[]> {
  const groups: Record<string, Finding[]> = {};
  for (const f of findings) {
    if (!groups[f.severity]) groups[f.severity] = [];
    groups[f.severity].push(f);
  }
  return groups;
}

function ResultsPageInner() {
  const params = useParams();
  const scanId = params?.scanId as string;

  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [error, setError] = useState('');

  const fetchScan = useCallback(async () => {
    try {
      const data = await getScan(scanId);
      setScan(data);
      return data.status;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan.');
      return 'failed';
    }
  }, [scanId]);

  useEffect(() => {
    if (!scanId) return;

    let timer: ReturnType<typeof setTimeout>;

    async function poll() {
      const status = await fetchScan();
      if (status === 'queued' || status === 'running') {
        timer = setTimeout(poll, 2000);
      }
    }

    poll();

    return () => clearTimeout(timer);
  }, [scanId, fetchScan]);

  if (error) {
    return (
      <main className="mx-auto max-w-3xl px-4 py-12">
        <div className="rounded-lg border border-red-700 bg-red-950/30 p-6 text-red-400">
          <h1 className="mb-2 text-xl font-bold">Error</h1>
          <p>{error}</p>
          <Link href="/scan" className="mt-4 inline-block text-sm text-cyan-400 hover:underline">
            ← Start a new scan
          </Link>
        </div>
      </main>
    );
  }

  if (!scan) {
    return (
      <main className="mx-auto max-w-3xl px-4 py-12 text-center">
        <div className="flex items-center justify-center gap-3 text-gray-400">
          <svg className="h-5 w-5 animate-spin" viewBox="0 0 24 24" fill="none">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
          </svg>
          Loading…
        </div>
      </main>
    );
  }

  const isPolling = scan.status === 'queued' || scan.status === 'running';
  const findings = scan.findings ?? [];

  return (
    <main className="mx-auto max-w-4xl px-4 py-10">
      {/* Header */}
      <div className="mb-8 flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h1 className="mb-1 text-2xl font-bold text-gray-100">Scan Results</h1>
          <p className="break-all text-sm text-cyan-400">{scan.url}</p>
          {scan.queued_at && (
            <p className="mt-1 text-xs text-gray-500">
              Started: {new Date(scan.queued_at).toLocaleString()}
            </p>
          )}
          {scan.finished_at && (
            <p className="text-xs text-gray-500">
              Completed: {new Date(scan.finished_at).toLocaleString()}
            </p>
          )}
        </div>
        <div className="shrink-0">
          <StatusBadge status={scan.status} />
        </div>
      </div>

      {/* Polling / in-progress state */}
      {isPolling && (
        <div className="mb-8 flex items-center gap-3 rounded-lg border border-yellow-700 bg-yellow-950/30 p-5 text-yellow-300">
          <svg className="h-5 w-5 animate-spin" viewBox="0 0 24 24" fill="none">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
          </svg>
          <span className="font-medium">Scan in progress… results will appear automatically.</span>
        </div>
      )}

      {/* Failed state */}
      {scan.status === 'failed' && (
        <div className="mb-8 rounded-lg border border-red-700 bg-red-950/30 p-5 text-red-400">
          <h2 className="mb-2 font-semibold">Scan Failed</h2>
          <p className="text-sm">{scan.error ?? 'An unknown error occurred.'}</p>
        </div>
      )}

      {/* Completed results */}
      {scan.status === 'completed' && (
        <>
          {/* Resolved IPs */}
          {scan.meta?.resolved_ips && scan.meta.resolved_ips.length > 0 && (
            <div className="mb-5 rounded-lg border border-gray-700 bg-gray-900 p-4">
              <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-gray-500">
                Resolved IPs
              </p>
              <div className="flex flex-wrap gap-2">
                {scan.meta.resolved_ips.map((ip: string) => (
                  <span key={ip} className="rounded bg-gray-800 px-2 py-0.5 font-mono text-xs text-gray-300">
                    {ip}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Summary bar */}
          <div className="mb-6">
            <ScanSummaryBar findings={findings} />
          </div>

          {/* Checks lists */}
          <div className="mb-6 grid gap-4 sm:grid-cols-3">
            <CheckList label="Completed" items={scan.meta?.completed_checks} color="text-green-400" />
            <CheckList label="Skipped" items={scan.meta?.skipped_checks} color="text-yellow-400" />
            <CheckList label="Errored" items={scan.meta?.errors} color="text-red-400" />
          </div>

          {/* Findings */}
          {findings.length > 0 ? (
            <section className="mb-8">
              <h2 className="mb-4 text-lg font-semibold text-gray-200">Findings</h2>
              {SEVERITY_ORDER.map((sev) => {
                const group = groupBySeverity(findings)[sev];
                if (!group?.length) return null;
                return (
                  <div key={sev} className="mb-6">
                    <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">
                      {sev} ({group.length})
                    </h3>
                    <div className="flex flex-col gap-3">
                      {group.map((f, i) => (
                        <FindingCard key={`${f.check_name}-${i}`} finding={f} />
                      ))}
                    </div>
                  </div>
                );
              })}
            </section>
          ) : (
            <div className="mb-8 rounded-lg border border-green-800 bg-green-950/20 p-5 text-green-400">
              No findings recorded.
            </div>
          )}

          {/* Download reports */}
          {scan.available_reports && scan.available_reports.length > 0 && (
            <section className="mb-8">
              <h2 className="mb-3 text-lg font-semibold text-gray-200">Download Reports</h2>
              <div className="flex flex-wrap gap-3">
                {scan.available_reports.map((fmt) => (
                  <a
                    key={fmt}
                    href={getReportUrl(scan.scan_id, fmt as 'json' | 'csv')}
                    download
                    className="rounded-lg border border-gray-700 bg-gray-800 px-4 py-2 text-sm font-medium text-gray-200 transition-colors hover:bg-gray-700"
                  >
                    Download {fmt.toUpperCase()}
                  </a>
                ))}
              </div>
            </section>
          )}

          {/* Disclaimer */}
          <div className="rounded-lg border border-gray-700 bg-gray-900/50 p-4 text-sm text-gray-500">
            <strong className="text-gray-400">Disclaimer:</strong> SentinelScan checks configuration
            signals only. A clean scan does <strong>NOT</strong> mean the site is free of
            vulnerabilities. Always conduct thorough professional security assessments.
          </div>
        </>
      )}

      <div className="mt-8">
        <Link href="/scan" className="text-sm text-cyan-500 hover:underline">
          ← Run another scan
        </Link>
      </div>
    </main>
  );
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    queued: 'bg-gray-700 text-gray-300',
    running: 'bg-yellow-700 text-yellow-100',
    completed: 'bg-green-700 text-green-100',
    failed: 'bg-red-700 text-red-100',
  };
  return (
    <span className={`rounded-full px-3 py-1 text-xs font-semibold capitalize ${styles[status] ?? 'bg-gray-700 text-gray-300'}`}>
      {status}
    </span>
  );
}

function CheckList({
  label,
  items,
  color,
}: {
  label: string;
  items?: string[];
  color: string;
}) {
  if (!items || items.length === 0) return null;
  return (
    <div className="rounded-lg border border-gray-700 bg-gray-900 p-3">
      <p className={`mb-2 text-xs font-semibold uppercase tracking-wide ${color}`}>
        {label} ({items.length})
      </p>
      <ul className="space-y-0.5">
        {items.map((item) => (
          <li key={item} className="text-xs text-gray-400">
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function ResultsPage() {
  return (
    <Suspense fallback={
      <main className="max-w-4xl mx-auto px-4 py-10">
        <div className="flex items-center gap-3 text-gray-400">
          <svg className="h-5 w-5 animate-spin" viewBox="0 0 24 24" fill="none">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
          </svg>
          Loading…
        </div>
      </main>
    }>
      <ResultsPageInner />
    </Suspense>
  );
}
