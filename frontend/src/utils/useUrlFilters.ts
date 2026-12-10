'use client';

import { useSearchParams, useRouter, usePathname } from 'next/navigation';
import { useCallback, useEffect, useState } from 'react';

/**
 * Sync filter state with URL query parameters so filters
 * survive page reloads and are shareable via URL.
 */
export function useUrlFilters() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();

  /** Read a query param (returns '' if absent). */
  const getParam = useCallback(
    (key: string) => searchParams.get(key) || '',
    [searchParams]
  );

  /** Set a single query param (empty string removes it). */
  const setParam = useCallback(
    (key: string, value: string) => {
      const params = new URLSearchParams(searchParams.toString());
      if (value) {
        params.set(key, value);
      } else {
        params.delete(key);
      }
      const qs = params.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname);
    },
    [searchParams, router, pathname]
  );

  /** Remove all query params (or all except the listed keys). */
  const clearParams = useCallback(
    (...keep: string[]) => {
      if (keep.length === 0) {
        router.replace(pathname);
        return;
      }
      const params = new URLSearchParams();
      for (const key of keep) {
        const val = searchParams.get(key);
        if (val) params.set(key, val);
      }
      const qs = params.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname);
    },
    [searchParams, router, pathname]
  );

  return { searchParams, getParam, setParam, clearParams };
}

/**
 * A text input bound to one query param, written to the URL only after the
 * user pauses typing for `delayMs`. The input keeps its own state, so
 * keystrokes are never lost to the asynchronous URL update, and one request
 * goes out per pause instead of one per keystroke.
 *
 * Returns [value, setValue]. Changes to the param from elsewhere (back and
 * forward, "Clear all") flow back into the input.
 */
export function useDebouncedUrlParam(
  key: string,
  delayMs: number = 300
): [string, (value: string) => void] {
  const { getParam, setParam } = useUrlFilters();
  const urlValue = getParam(key);

  const [value, setValue] = useState(urlValue);
  // The URL value last seen, and the last value this hook itself wrote.
  const [seenUrlValue, setSeenUrlValue] = useState(urlValue);
  const [committed, setCommitted] = useState(urlValue);

  // Adjust state during render (not in an effect) when the URL moves.
  if (urlValue !== seenUrlValue) {
    setSeenUrlValue(urlValue);
    // Our own commit arriving back is not news; anything else is.
    if (urlValue !== committed) {
      setValue(urlValue);
      setCommitted(urlValue);
    }
  }

  useEffect(() => {
    if (value === urlValue) return;
    const timer = setTimeout(() => {
      setCommitted(value);
      setParam(key, value);
    }, delayMs);
    return () => clearTimeout(timer);
  }, [value, urlValue, key, delayMs, setParam]);

  return [value, setValue];
}
