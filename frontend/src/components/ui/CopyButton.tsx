'use client';

import React, { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import clsx from 'clsx';

/** Copy `text` to the clipboard, confirming for two seconds. */
export default function CopyButton({
  text,
  label = 'Copy',
  className,
}: {
  text: string;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!copied && !failed) return;
    const t = setTimeout(() => {
      setCopied(false);
      setFailed(false);
    }, 2000);
    return () => clearTimeout(t);
  }, [copied, failed]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      // Clipboard API unavailable (e.g. plain http): the text stays selectable.
      setFailed(true);
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={clsx('btn-secondary shrink-0 text-xs inline-flex items-center gap-1.5', className)}
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 text-green-400" aria-hidden="true" />
      ) : (
        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
      )}
      <span aria-live="polite">{copied ? 'Copied' : failed ? 'Select and copy' : label}</span>
    </button>
  );
}
