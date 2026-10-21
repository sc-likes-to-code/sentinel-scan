'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { createScan } from '@/lib/api';

const CHECK_CATEGORIES = [
  {
    icon: '🔒',
    title: 'HTTPS Redirect',
    description: 'Verifies that HTTP requests are permanently redirected to HTTPS.',
  },
  {
    icon: '🛡️',
    title: 'Security Headers',
    description:
      'Checks for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy response headers.',
  },
  {
    icon: '🌐',
    title: 'CORS Configuration',
    description:
      'Detects overly permissive Access-Control-Allow-Origin policies that expose APIs to untrusted origins.',
  },
  {
    icon: '🖥️',
    title: 'Server Info',
    description:
      'Identifies Server and X-Powered-By headers that leak technology stack information to attackers.',
  },
  {
    icon: '📜',
    title: 'TLS Certificate',
    description:
      'Validates that the TLS certificate is not expired, self-signed, or using a weak protocol version.',
  },
];

export default function HomePage() {
  const router = useRouter();
  const [url, setUrl] = useState('');
  const [urlError, setUrlError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');

  async function handleQuickScan(e: React.FormEvent) {
    e.preventDefault();
    setUrlError('');
    setSubmitError('');

    if (!url.trim()) {
      setUrlError('Please enter a URL.');
      return;
    }

    setSubmitting(true);
    try {
      const result = await createScan({ url: url.trim() });
      router.push(`/scan/${result.scan_id}/results`);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Failed to start scan.');
      setSubmitting(false);
    }
  }

  return (
    <main className="mx-auto max-w-5xl px-4 py-12">
      {/* Hero */}
      <section className="mb-14 text-center">
        <h1 className="mb-3 text-5xl font-extrabold tracking-tight text-cyan-400">
          SentinelScan
        </h1>
        <p className="mb-2 text-lg font-medium text-gray-300">
          Automated Web Security Configuration Scanner
        </p>
        <p className="mb-1 text-sm text-gray-500">
          IBM SkillsBuild Cyber Security 2026
        </p>
        <p className="mx-auto mt-4 max-w-2xl text-gray-400">
          SentinelScan automatically audits a web target for common security misconfigurations —
          HTTPS enforcement, security response headers, CORS policies, server information disclosure,
          and TLS certificate validity — and produces structured, actionable findings.
        </p>
      </section>

      {/* Quick scan form */}
      <section className="mb-14 rounded-xl border border-gray-700 bg-gray-900 p-6">
        <h2 className="mb-4 text-lg font-semibold text-gray-200">Quick Scan</h2>
        <form onSubmit={handleQuickScan} className="flex flex-col gap-3 sm:flex-row">
          <div className="flex-1">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="w-full rounded-lg border border-gray-700 bg-gray-800 px-4 py-2.5 text-gray-100 placeholder-gray-500 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
              aria-label="Target URL"
            />
            {urlError && (
              <p className="mt-1 text-sm text-red-400">{urlError}</p>
            )}
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-cyan-600 px-6 py-2.5 font-semibold text-white transition-colors hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? 'Starting…' : 'Start Scan'}
          </button>
        </form>
        {submitError && (
          <p className="mt-3 text-sm text-red-400">{submitError}</p>
        )}
        <p className="mt-3 text-xs text-yellow-500">
          ⚠ Only scan websites you own or are authorized to test.
        </p>
      </section>

      {/* What SentinelScan checks */}
      <section className="mb-14">
        <h2 className="mb-6 text-xl font-semibold text-gray-200">What SentinelScan Checks</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {CHECK_CATEGORIES.map((cat) => (
            <div
              key={cat.title}
              className="rounded-lg border border-gray-700 bg-gray-900 p-4"
            >
              <div className="mb-2 text-2xl">{cat.icon}</div>
              <h3 className="mb-1 font-semibold text-gray-100">{cat.title}</h3>
              <p className="text-sm text-gray-400">{cat.description}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Demo Lab link */}
      <section className="mb-14 flex items-center justify-between rounded-lg border border-cyan-800 bg-cyan-950/30 p-5">
        <div>
          <h2 className="font-semibold text-cyan-300">Demo Lab</h2>
          <p className="text-sm text-gray-400">
            Explore pre-captured scan results without hitting a live target.
          </p>
        </div>
        <Link
          href="/demo"
          className="rounded-lg bg-cyan-700 px-5 py-2 text-sm font-semibold text-white transition-colors hover:bg-cyan-600"
        >
          See it in action →
        </Link>
      </section>

      {/* Recent scans empty state */}
      <section className="mb-8">
        <h2 className="mb-4 text-xl font-semibold text-gray-200">Recent Scans</h2>
        <div className="rounded-lg border border-dashed border-gray-700 bg-gray-900/50 py-10 text-center">
          <p className="text-gray-500">Run your first scan above.</p>
          <Link
            href="/history"
            className="mt-3 inline-block text-sm text-cyan-500 hover:underline"
          >
            View all history →
          </Link>
        </div>
      </section>

      {/* Disclaimer */}
      <footer className="rounded-lg border border-yellow-800 bg-yellow-950/20 p-4 text-center text-sm text-yellow-400">
        <strong>Responsible Use:</strong> Only scan websites you own or are explicitly authorized to
        test. Unauthorised scanning may be illegal.
      </footer>
    </main>
  );
}
