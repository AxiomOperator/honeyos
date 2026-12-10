import React from 'react';
import clsx from 'clsx';

const styles: Record<string, string> = {
  open: 'bg-red-500/15 border-red-500/30 text-red-400',
  acknowledged: 'bg-amber-500/15 border-amber-500/30 text-amber-400',
  closed: 'bg-gray-500/15 border-gray-500/30 text-gray-400',
};

export default function IncidentStatusBadge({ status, className }: { status: string; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium border capitalize',
        styles[status] ?? styles.closed,
        className
      )}
    >
      {status}
    </span>
  );
}
