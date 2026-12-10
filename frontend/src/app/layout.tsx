import type { Metadata } from 'next';
import { connection } from 'next/server';
import { Inter } from 'next/font/google';
import './globals.css';
import AuthGate from '@/components/shared/AuthGate';

const inter = Inter({ subsets: ['latin'], variable: '--font-inter' });

export const metadata: Metadata = {
  title: 'HoneyOS - Network Deception & Intrusion Detection',
  description:
    'Open-source honeypot management and intrusion detection system with multi-protocol deception, session recording, and real-time alerts.',
  icons: {
    icon: [
      { url: '/favicon.ico', sizes: 'any' },
      { url: '/favicon-16x16.png', sizes: '16x16', type: 'image/png' },
      { url: '/favicon-32x32.png', sizes: '32x32', type: 'image/png' },
    ],
    apple: '/apple-touch-icon.png',
  },
  manifest: '/site.webmanifest',
};

/**
 * Serialise a string for an inline <script>. JSON.stringify alone does not
 * stop "</script>" or "<!--" inside the value from ending the script
 * element, so angle brackets are escaped too. (The line and paragraph
 * separators are legal in string literals since ES2019.)
 */
function inlineScriptString(value: string): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e');
}

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Runtime API URL override. Without connection() Next prerenders this
  // layout at build time and API_URL is frozen into the image; awaiting it
  // makes every page render per request so the container's environment wins.
  await connection();
  const apiUrl = process.env.API_URL || '';

  return (
    <html lang="en" className="dark">
      <body
        className={`${inter.variable} font-sans antialiased bg-[#0a0a0f] text-gray-200`}
      >
        {apiUrl && (
          <script
            dangerouslySetInnerHTML={{
              __html: `window.__HONEYOS_API_URL__=${inlineScriptString(apiUrl)};`,
            }}
          />
        )}
        <AuthGate>{children}</AuthGate>
      </body>
    </html>
  );
}
