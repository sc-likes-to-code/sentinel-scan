'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ScanSummary, listScans, getReportUrl } from '@/lib/api';
import { severityBadgeColor } from '@/lib/utils';

const STATUS_BADGE: Record<string, string> = {
  queued: 'bg-gray-700 text-gray-300',
  running: 'bg-yellow-700 text-yellow-100',
  completed: 'bg-green-700 text-green-100',
  failed: 'bg-red-700 text-red-100',
};

function SeverityPills({ scan }: { scan: ScanSummary }) {
  const counts = scan.finding_counts ?? {};
  const entries = Object.entries(counts).filter(([, n]) => n > 0);
  if (entries.length === 0) {
    return <span className="text-xs text-gray-500">No findings</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {entries.map(([sev, count]) => (
        <span
          key={sev}
          className={`rounded px-2 py-0.5 text-xs font-semibold ${severityBadgeColor(sev)}`}
        >
          {sev}: {count}
        </span>
      ))}
    </div>
  );
}

export default function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [persistenceNote, setPersistenceNote] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    listScans()
      .then((data) => {
        setScans(data.scans);
        setPersistenceNote(data.persistence_note ?? '');
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Failed to load scan history.');
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <main className="mx-auto max-w-4xl px-4 py-10">
      <h1 className="mb-2 text-3xl font-bold text-cyan-400">Scan History</h1>
      <p className="mb-6 text-gray-400">All scans run in this session.</p>

      {/* Persistence note */}
      {persistenceNote && (
        <div className="mb-6 flex gap-3 rounded-lg border border-cyan-800 bg-cyan-950/30 p-4 text-sm text-cyan-300">
          <span className="mt-0.5 shrink-0">ℹ</span>
          <p>{persistenceNote}</p>
        </div>
      )}

      {loading && (
        <div className="flex items-center gap-3 text-gray-400">
          <svg className="h-5 w-5 animate-spin" viewBox="0 0 24 24" fill="none">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
          </svg>
          Loading history…
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-700 bg-red-950/30 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      {!loading && !error && scans.length === 0 && (
        <div className="rounded-lg border border-dashed border-gray-700 bg-gray-900/50 py-14 text-center">
          <p className="text-gray-400">No scans yet. Start a scan to see results here.</p>
          <Link
            href="/scan"
            className="mt-4 inline-block rounded-lg bg-cyan-700 px-5 py-2 text-sm font-semibold text-white hover:bg-cyan-600"
          >
            Start a Scan
          </Link>
        </div>
      )}

      {!loading && scans.length > 0 && (
        <div className="flex flex-col gap-4">
          {scans.map((scan) => (
            <ScanCard key={scan.scan_id} scan={scan} />
          ))}
        </div>
      )}
    </main>
  );
}

function ScanCard({ scan }: { scan: ScanSummary }) {
  return (
    <div className="rounded-xl border border-gray-700 bg-gray-900 p-5">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Link
            href={`/scan/${scan.scan_id}/results`}
            className="break-all text-sm font-semibold text-cyan-400 hover:underline"
          >
            {scan.url}
          </Link>
          <p className="mt-0.5 text-xs text-gray-500">
            {scan.queued_at ? new Date(scan.queued_at).toLocaleString() : ''}
          </p>
        </div>
        <span
          className={`shrink-0 rounded-full px-3 py-1 text-xs font-semibold capitalize ${STATUS_BADGE[scan.status] ?? 'bg-gray-700 text-gray-300'}`}
        >
          {scan.status}
        </span>
      </div>

      <SeverityPills scan={scan} />

      {/* Actions */}
      <div className="mt-4 flex flex-wrap gap-3">
        <Link
          href={`/scan/${scan.scan_id}/results`}
          className="rounded-lg border border-gray-600 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-200 transition-colors hover:bg-gray-700"
        >
          View Results
        </Link>
        {scan.available_reports?.map((fmt) => (
          <a
            key={fmt}
            href={getReportUrl(scan.scan_id, fmt as 'json' | 'csv')}
            download
            className="rounded-lg border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-400 transition-colors hover:bg-gray-700"
          >
            ↓ {fmt.toUpperCase()}
          </a>
        ))}
      </div>
    </div>
  );
}
