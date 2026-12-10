'use client';

import { useEffect } from 'react';
import { useStore } from '@/stores/useStore';

interface SensorFilterProps {
  /** Current value: '' (all), 'local' (this host) or a sensor id. */
  value: string;
  onChange: (value: string) => void;
  id?: string;
  className?: string;
}

/**
 * "Which sensor?" select for list pages.  Rendered only on a central
 * instance (or when a sensor filter is already set, e.g. from a link), so
 * standalone installs see no extra control.
 */
export default function SensorFilter({ value, onChange, id, className }: SensorFilterProps) {
  const sensors = useStore((s) => s.sensors);
  const fetchSensors = useStore((s) => s.fetchSensors);

  useEffect(() => {
    if (!sensors) void fetchSensors();
  }, [sensors, fetchSensors]);

  const items = sensors?.items ?? [];
  if (sensors?.mode !== 'central' && !value) return null;

  const known = new Set(items.map((s) => s.id));
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className={className ?? 'select-field text-sm'}
      aria-label={id ? undefined : 'Sensor'}
    >
      <option value="">All sensors</option>
      <option value="local">This host</option>
      {items.map((s) => (
        <option key={s.id} value={s.id}>
          {s.name}
        </option>
      ))}
      {value && value !== 'local' && !known.has(value) && <option value={value}>{value}</option>}
    </select>
  );
}
