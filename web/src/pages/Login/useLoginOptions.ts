import { useEffect, useRef, useState } from 'react';
import { fetchLoginOptions } from '../../api/client';
import type { LoginOptions } from '../../types/api';

const AUTO_RETRIES = 3;
const RETRY_INTERVAL_MS = 5000;
const MIN_FEEDBACK_MS = 900;

type Retry = 'auto' | 'manual';

export type LoginOptionsFailure = {
  status: 'offline';
  error: unknown;
  loadMs: number;
  retrying: boolean;
};

type OptionsLoad =
  | { status: 'loading'; loadMs: null }
  | { status: 'ready'; loadMs: number; options: LoginOptions }
  | LoginOptionsFailure;

// Only the public configuration GET may be retried. Login and verification
// actions are intentionally not arguments to this scheduler.
export function useLoginOptions() {
  const [load, setLoad] = useState<OptionsLoad>({ status: 'loading', loadMs: null });
  const manual = useRef<(() => void) | null>(null);

  useEffect(() => {
    let active = true;
    let attempts = 0;
    let timer: number | undefined;

    async function request(retry: Retry | null) {
      if (!active || (retry && !manual.current)) return;
      // Consume the pending slot synchronously, even before React disables the button.
      manual.current = null;
      window.clearTimeout(timer);
      if (retry === 'auto') attempts++;
      if (retry) {
        setLoad((last) => last.status === 'offline'
          ? { ...last, retrying: true }
          : last);
      }

      const start = performance.now();
      let result: { options: LoginOptions } | { error: unknown };
      try {
        result = { options: await fetchLoginOptions() };
      } catch (error) {
        result = { error };
      }
      if (!active) return;

      const finished = performance.now();
      const loadMs = Math.round(finished - start);
      const settle = () => {
        if (!active) return;
        if ('options' in result) {
          setLoad({ status: 'ready', options: result.options, loadMs });
          return;
        }

        // Measure from network failure, not from the end of the spinner.
        // Manual requests neither spend nor replenish the automatic budget.
        setLoad({ status: 'offline', error: result.error, loadMs, retrying: false });
        manual.current = () => void request('manual');
        if (attempts < AUTO_RETRIES) {
          const retryAt = finished + RETRY_INTERVAL_MS;
          timer = window.setTimeout(() => void request('auto'), Math.max(0, Math.ceil(retryAt - performance.now())));
        }
      };
      if (retry && loadMs < MIN_FEEDBACK_MS) {
        timer = window.setTimeout(settle, MIN_FEEDBACK_MS - loadMs);
      } else {
        settle();
      }
    }

    // StrictMode immediately disposes its probe effect; don't send two GETs.
    void Promise.resolve().then(() => request(null));
    return () => {
      active = false;
      manual.current = null;
      window.clearTimeout(timer);
    };
  }, []);

  return { load, retry: () => manual.current?.() };
}
