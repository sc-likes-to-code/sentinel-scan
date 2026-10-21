import type { Metadata } from 'next';
import Link from 'next/link';

export const metadata: Metadata = {
  title: 'Help — SentinelScan',
  description: 'Documentation for SentinelScan — checks, findings, CLI reference, and limitations.',
};

function Section({
  id,
  title,
  children,
}: {
  id: string;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section id={id} className="mb-12 scroll-mt-20">
      <h2 className="mb-4 text-xl font-bold text-cyan-400">{title}</h2>
      {children}
    </section>
  );
}

function SubSection({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="mb-6 rounded-lg border border-gray-700 bg-gray-900 p-5">
      <h3 className="mb-2 font-semibold text-gray-100">{title}</h3>
      {children}
    </div>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <p className="mb-1 text-sm text-gray-400">
      <span className="font-medium text-gray-300">{label}:</span> {value}
    </p>
  );
}

export default function HelpPage() {
  return (
    <main className="mx-auto max-w-3xl px-4 py-12">
      <h1 className="mb-3 text-4xl font-extrabold text-cyan-400">Help &amp; Documentation</h1>
      <p className="mb-10 text-gray-400">
        Reference guide for SentinelScan — an automated web security configuration scanner built for
        IBM SkillsBuild Cyber Security 2026.
      </p>

      {/* Overview */}
      <Section id="overview" title="What SentinelScan Does">
        <p className="text-gray-400">
          SentinelScan is a command-line and web-based tool that performs automated, non-intrusive
          security configuration checks against a target URL. It inspects HTTP response headers,
          redirect behaviour, CORS policies, server information disclosure, and TLS certificate
          health. Results are classified by severity and exported as JSON and/or CSV reports.
        </p>
        <p className="mt-3 text-gray-400">
          SentinelScan is a{' '}
          <span className="text-yellow-400">configuration signal scanner</span>, not a penetration
          testing tool. It does not exploit vulnerabilities or send malicious payloads.
        </p>
      </Section>

      {/* Checks explained */}
      <Section id="checks" title="Checks Explained">
        <SubSection title="HTTPS Redirect">
          <Field label="What it checks" value="Whether an HTTP request to the target is redirected to HTTPS with a 301 or 308 status code." />
          <Field label="Why it matters" value="Sites without enforced HTTPS redirect allow traffic to be intercepted in plain text, enabling man-in-the-middle attacks." />
        </SubSection>

        <SubSection title="Content-Security-Policy (CSP)">
          <Field label="What it checks" value="Presence of the Content-Security-Policy response header and whether it contains an unsafe wildcard default-src." />
          <Field label="Why it matters" value="CSP is the primary browser-level defence against Cross-Site Scripting (XSS). A missing or overly permissive policy leaves users exposed." />
        </SubSection>

        <SubSection title="HTTP Strict Transport Security (HSTS)">
          <Field label="What it checks" value="Presence of the Strict-Transport-Security header with a max-age of at least 6 months (15552000 seconds)." />
          <Field label="Why it matters" value="HSTS instructs browsers to always use HTTPS, preventing protocol-downgrade attacks even if the user types HTTP." />
        </SubSection>

        <SubSection title="X-Content-Type-Options">
          <Field label="What it checks" value="Presence of the X-Content-Type-Options: nosniff header." />
          <Field label="Why it matters" value="Without this header, browsers may MIME-sniff response content and execute scripts disguised as non-script content." />
        </SubSection>

        <SubSection title="X-Frame-Options">
          <Field label="What it checks" value="Presence of the X-Frame-Options header (DENY or SAMEORIGIN) or an equivalent CSP frame-ancestors directive." />
          <Field label="Why it matters" value="Missing frame protection enables clickjacking attacks where the site is loaded in a hidden iframe to trick users." />
        </SubSection>

        <SubSection title="Referrer-Policy">
          <Field label="What it checks" value="Presence of the Referrer-Policy header with a value that limits referrer information leakage." />
          <Field label="Why it matters" value="Without a strict Referrer-Policy, sensitive URL fragments may be leaked to third-party resources via the Referer header." />
        </SubSection>

        <SubSection title="CORS Configuration">
          <Field label="What it checks" value="Whether the Access-Control-Allow-Origin header is set to a wildcard (*) for cross-origin requests." />
          <Field label="Why it matters" value="A wildcard CORS policy allows any origin to make credentialed cross-origin requests, potentially exposing authenticated API data." />
        </SubSection>

        <SubSection title="Server Information Disclosure">
          <Field label="What it checks" value="Whether the Server or X-Powered-By response headers reveal specific software names or version numbers." />
          <Field label="Why it matters" value="Exposing server software and versions allows attackers to quickly identify known vulnerabilities for that technology." />
        </SubSection>

        <SubSection title="TLS Certificate">
          <Field label="What it checks" value="Certificate expiry, whether the certificate is self-signed, and whether TLS 1.2 or later is negotiated." />
          <Field label="Why it matters" value="Expired or self-signed certificates generate browser warnings and break the chain of trust. Weak TLS versions are cryptographically broken." />
        </SubSection>
      </Section>

      {/* Reading findings */}
      <Section id="findings" title="How to Read Findings">
        <p className="mb-4 text-gray-400">
          Each finding has a <strong className="text-gray-200">severity</strong> and a{' '}
          <strong className="text-gray-200">finding type</strong>.
        </p>

        <h3 className="mb-3 font-semibold text-gray-200">Severity Levels</h3>
        <div className="mb-6 overflow-x-auto rounded-lg border border-gray-700">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-700 bg-gray-800">
                <th className="px-4 py-2 text-left font-semibold text-gray-300">Severity</th>
                <th className="px-4 py-2 text-left font-semibold text-gray-300">Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {[
                ['CRITICAL', 'Immediate risk. Exploit or exposure is straightforward; fix urgently.'],
                ['HIGH', 'Significant security weakness requiring prompt attention.'],
                ['MEDIUM', 'Moderate risk that should be addressed in a regular patching cycle.'],
                ['LOW', 'Minor weakness or defence-in-depth gap with limited direct impact.'],
                ['INFO', 'Informational observation with no direct security impact on its own.'],
              ].map(([sev, desc]) => (
                <tr key={sev} className="bg-gray-900">
                  <td className="px-4 py-2 font-mono font-semibold text-yellow-300">{sev}</td>
                  <td className="px-4 py-2 text-gray-400">{desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <h3 className="mb-3 font-semibold text-gray-200">Finding Types</h3>
        <div className="overflow-x-auto rounded-lg border border-gray-700">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-700 bg-gray-800">
                <th className="px-4 py-2 text-left font-semibold text-gray-300">Type</th>
                <th className="px-4 py-2 text-left font-semibold text-gray-300">Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {[
                ['confirmed', 'A definitive misconfiguration was detected in the response.'],
                ['potential', 'A possible issue that may require manual review to confirm.'],
                ['pass', 'The check passed — the expected secure configuration was found.'],
                ['error', 'The check could not complete due to a network or parsing error.'],
              ].map(([type, desc]) => (
                <tr key={type} className="bg-gray-900">
                  <td className="px-4 py-2 font-mono font-semibold text-cyan-300">{type}</td>
                  <td className="px-4 py-2 text-gray-400">{desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      {/* CLI Reference */}
      <Section id="cli" title="CLI Reference">
        <p className="mb-4 text-gray-400">
          SentinelScan can be run directly from the command line. The scanner is located at{' '}
          <code className="rounded bg-gray-800 px-1 py-0.5 font-mono text-xs text-cyan-300">
            main.py
          </code>{' '}
          in the project root.
        </p>
        <div className="flex flex-col gap-3">
          {[
            { desc: 'Basic scan with default settings:', cmd: 'python main.py https://example.com' },
            { desc: 'Output as JSON only:', cmd: 'python main.py https://example.com --output json' },
            { desc: 'Output as CSV only:', cmd: 'python main.py https://example.com --output csv' },
            {
              desc: 'Both formats with custom timeout:',
              cmd: 'python main.py https://example.com --output both --timeout 15',
            },
            { desc: 'Run the test suite:', cmd: 'python -m pytest tests/test_scanner.py -v' },
          ].map(({ desc, cmd }) => (
            <div key={cmd} className="rounded-lg border border-gray-700 bg-gray-900 p-4">
              <p className="mb-2 text-sm text-gray-400">{desc}</p>
              <pre className="overflow-x-auto rounded bg-gray-950 p-3 font-mono text-sm text-cyan-300">
                {cmd}
              </pre>
            </div>
          ))}
        </div>
      </Section>

      {/* Known limitations */}
      <Section id="limitations" title="Known Limitations">
        <ul className="list-inside list-disc space-y-2 text-sm text-gray-400">
          <li>
            SentinelScan makes a small number of HTTP requests only — it does not crawl or spider the
            entire site.
          </li>
          <li>
            CORS checks send a synthetic cross-origin preflight and may not reflect the full CORS
            policy for all endpoints.
          </li>
          <li>
            TLS checks rely on Python&apos;s <code className="text-cyan-300">ssl</code> module and
            do not test all TLS cipher suites or protocol renegotiation edge cases.
          </li>
          <li>
            Redirect chains longer than the configured follow limit may not be fully resolved.
          </li>
          <li>
            Some security headers (e.g. CSP) can be set via <code className="text-cyan-300">&lt;meta&gt;</code>{' '}
            tags in HTML; SentinelScan only inspects HTTP response headers.
          </li>
          <li>
            Sites behind WAFs, CDNs, or bot-protection systems may return misleading or blocked
            responses that affect check accuracy.
          </li>
          <li>
            SentinelScan does not authenticate — checks are performed against the publicly accessible
            surface of the target only.
          </li>
        </ul>
      </Section>

      {/* Responsible use */}
      <Section id="responsible-use" title="Responsible Use">
        <div className="rounded-lg border border-yellow-700 bg-yellow-950/20 p-5 text-sm text-yellow-300">
          <p className="mb-2 font-semibold text-yellow-200">⚠ Important</p>
          <p>
            Only scan websites and services you own or have <strong>explicit written
            authorisation</strong> to test. Unauthorised scanning may violate computer misuse
            legislation in your jurisdiction, including the Computer Fraud and Abuse Act (CFAA) in
            the USA, the Computer Misuse Act in the UK, and equivalent laws elsewhere.
          </p>
          <p className="mt-3">
            This tool is intended for education and authorised security assessments only. The authors
            accept no liability for misuse.
          </p>
        </div>
      </Section>

      {/* References */}
      <Section id="references" title="References">
        <ul className="space-y-2 text-sm">
          <li>
            <a
              href="https://owasp.org/www-project-secure-headers/"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400 hover:underline"
            >
              OWASP Secure Headers Project
            </a>
            {' '}— comprehensive reference for HTTP security headers.
          </li>
          <li>
            <a
              href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400 hover:underline"
            >
              MDN Web Docs — HTTP Headers
            </a>
            {' '}— browser-focused documentation for all HTTP headers.
          </li>
          <li>
            <a
              href="https://www.rfc-editor.org/rfc/rfc6797"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400 hover:underline"
            >
              RFC 6797 — HTTP Strict Transport Security (HSTS)
            </a>
            {' '}— the formal specification for the Strict-Transport-Security header.
          </li>
        </ul>
      </Section>

      {/* Back link */}
      <div className="mt-4">
        <Link href="/" className="text-sm text-cyan-500 hover:underline">
          ← Back to Home
        </Link>
      </div>
    </main>
  );
}
