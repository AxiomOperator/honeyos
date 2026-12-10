import React from 'react';
import clsx from 'clsx';

/** Marks a source on the local network: someone already inside. */
export default function InternalBadge({ className }: { className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 rounded-md text-xs font-sans font-semibold uppercase tracking-wider border bg-fuchsia-500/15 border-fuchsia-500/30 text-fuchsia-300',
        className
      )}
      title="Source address is on the local network"
    >
      Internal
    </span>
  );
}
