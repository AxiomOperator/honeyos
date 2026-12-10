/**
 * Security headers for every page.
 *
 * The CSP deliberately leaves script-src and connect-src open: Next injects
 * inline bootstrap scripts, the root layout inlines the runtime API URL, and
 * the browser talks to the backend on another port (or an API_URL host).
 * What it does lock down is framing (clickjacking), plugins, <base>
 * hijacking and form targets.
 */
const securityHeaders = [
  {
    key: 'Content-Security-Policy',
    value: [
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; '),
  },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  poweredByHeader: false,
  async headers() {
    return [{ source: '/:path*', headers: securityHeaders }];
  },
};
module.exports = nextConfig;
