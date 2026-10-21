'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { createScan } from '@/lib/api';

export default function ScanPage() {
  const router = useRouter();
  const [url, setUrl] = useState('');
  const [timeout, setTimeout] = useState('10');
  const [outputFormat, setOutputFormat] = useState('both');
  const [urlError, setUrlError] = useState('');
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  function validateUrl(value: string): string {
    if (!value.trim()) return 'URL is required.';
    if (!value.startsWith('http://') && !value.startsWith('https://')) {
      return 'URL must start with http:// or https://';
    }
    return '';
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitError('');

    const err = validateUrl(url);
    setUrlError(err);
    if (err) return;

    setSubmitting(true);
    try {
      const result = await createScan({ url: url.trim(), timeout: parseInt(timeout, 10), output: outputFormat });
      router.push(`/scan/${result.scan_id}/results`);
    } catch (error) {
      setSubmitError(error instanceof Error ? error.message : 'Failed to start scan.');
      setSubmitting(false);
    }
  }

  return (
    <main className="mx-auto max-w-2xl px-4 py-12">
      <h1 className="mb-2 text-3xl font-bold text-cyan-400">New Scan</h1>
      <p className="mb-8 text-gray-400">
        Configure and launch a security configuration scan against a target URL.
      </p>

      <form
        onSubmit={handleSubmit}
        className="rounded-xl border border-gray-700 bg-gray-900 p-6"
        noValidate
      >
        {/* URL */}
        <div className="mb-5">
          <label htmlFor="url" className="mb-1.5 block text-sm font-medium text-gray-300">
            Target URL <span className="text-red-400">*</span>
          </label>
          <input
            id="url"
            type="text"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (urlError) setUrlError(validateUrl(e.target.value));
            }}
            placeholder="https://example.com"
            required
            className="w-full rounded-lg border border-gray-700 bg-gray-800 px-4 py-2.5 text-gray-100 placeholder-gray-500 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
            aria-describedby={urlError ? 'url-error' : undefined}
          />
          {urlError && (
            <p id="url-error" className="mt-1 text-sm text-red-400">
              {urlError}
            </p>
          )}
        </div>

        {/* Timeout */}
        <div className="mb-5">
          <label htmlFor="timeout" className="mb-1.5 block text-sm font-medium text-gray-300">
            Timeout
          </label>
          <select
            id="timeout"
            value={timeout}
            onChange={(e) => setTimeout(e.target.value)}
            className="w-full rounded-lg border border-gray-700 bg-gray-800 px-4 py-2.5 text-gray-100 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
          >
            <option value="5">5 seconds</option>
            <option value="10">10 seconds (default)</option>
            <option value="15">15 seconds</option>
            <option value="20">20 seconds</option>
            <option value="30">30 seconds</option>
          </select>
        </div>

        {/* Output format */}
        <div className="mb-6">
          <label htmlFor="output" className="mb-1.5 block text-sm font-medium text-gray-300">
            Output Format
          </label>
          <select
            id="output"
            value={outputFormat}
            onChange={(e) => setOutputFormat(e.target.value)}
            className="w-full rounded-lg border border-gray-700 bg-gray-800 px-4 py-2.5 text-gray-100 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
          >
            <option value="both">Both (default)</option>
            <option value="json">JSON only</option>
            <option value="csv">CSV only</option>
          </select>
        </div>

        {submitError && (
          <p className="mb-4 rounded-lg border border-red-700 bg-red-950/40 px-4 py-3 text-sm text-red-400">
            {submitError}
          </p>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-6 py-3 font-semibold text-white transition-colors hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {submitting ? (
            <>
              <svg
                className="h-4 w-4 animate-spin"
                viewBox="0 0 24 24"
                fill="none"
              >
                <circle
                  className="opacity-25"
                  cx="12"
                  cy="12"
                  r="10"
                  stroke="currentColor"
                  strokeWidth="4"
                />
                <path
                  className="opacity-75"
                  fill="currentColor"
                  d="M4 12a8 8 0 018-8v8H4z"
                />
              </svg>
              Starting Scan…
            </>
          ) : (
            'Start Scan'
          )}
        </button>
      </form>

      {/* Authorized use notice */}
      <div className="mt-6 rounded-lg border border-yellow-800 bg-yellow-950/20 p-4 text-sm text-yellow-400">
        <strong>Authorized Use Only.</strong> Only scan websites you own or have explicit written
        permission to test. Unauthorized scanning may violate applicable law.
      </div>
    </main>
  );
}
