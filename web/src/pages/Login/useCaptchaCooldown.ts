import { useCallback, useEffect, useRef, useState } from 'react';
import { APIRequestError } from '../../api/client';

const STORAGE_KEY = 'cheesewaf-login-captcha-retry-at';
const MAX_SECONDS = 60;

function storedDeadline() {
  try {
    const until = Number(window.localStorage.getItem(STORAGE_KEY));
    const now = Date.now();
    if (Number.isSafeInteger(until) && until > now && until <= now + MAX_SECONDS * 1000) return until;
  } catch {
    // Storage can be unavailable in private browsing. The tab still observes its own pause.
  }
  return 0;
}

// Share only the server's short wait across tabs, never a username, proof or receipt.
// Expiry enables a manual retry; it must not schedule a new challenge or replay a form.
export function useCaptchaCooldown(enabled: boolean, onPause: () => void) {
  const [until, setUntil] = useState(0);
  const deadline = useRef(0);

  const pause = useCallback((next: number) => {
    if (next <= deadline.current) return;
    deadline.current = next;
    setUntil(next);
    onPause();
  }, [onPause]);

  useEffect(() => {
    if (!enabled) return;
    const sync = () => pause(storedDeadline());
    const onStorage = (event: StorageEvent) => {
      if (event.key === STORAGE_KEY) sync();
    };
    window.addEventListener('storage', onStorage);
    sync();
    return () => window.removeEventListener('storage', onStorage);
  }, [enabled, pause]);

  useEffect(() => {
    if (!until) return;
    const timer = window.setTimeout(() => {
      if (deadline.current !== until) return;
      deadline.current = 0;
      setUntil(0);
    }, Math.max(0, until - Date.now()));
    return () => window.clearTimeout(timer);
  }, [until]);

  const pauseIfLimited = useCallback((error: unknown) => {
    if (!enabled || !(error instanceof APIRequestError)
      || (error.code !== 'CAPTCHA_RATE_LIMITED' && error.code !== 'CAPTCHA_CAPACITY_REACHED')) return false;
    const data = error.data;
    const hint = data && typeof data === 'object' && 'retry_after_seconds' in data ? data.retry_after_seconds : null;
    const seconds = typeof hint === 'number' && Number.isInteger(hint) && hint > 0 ? Math.min(hint, MAX_SECONDS) : 1;
    const next = Math.max(storedDeadline(), Date.now() + seconds * 1000);
    pause(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, String(deadline.current));
    } catch {
      // Persistence is optional; the server enforces the limit.
    }
    return true;
  }, [enabled, pause]);

  // A stable guard also covers queued callbacks before React disables the controls.
  const isCooling = useCallback(() => enabled && deadline.current > Date.now(), [enabled]);
  return { cooling: enabled && until > 0, isCooling, pauseIfLimited };
}
