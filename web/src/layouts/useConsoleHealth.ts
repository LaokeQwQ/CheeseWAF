import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { fetchHealth } from '../api/client';
import { usePageVisibility } from '../hooks/usePollingVisibility';

export const HEALTH_RETRIES = 3;
const POLL_MS = 15_000;

export function useConsoleHealth() {
  const visible = usePageVisibility();
  const [manual, setManual] = useState(false);
  const health = useQuery({
    queryKey: ['shell-health'],
    queryFn: async () => {
      const health = await fetchHealth();
      if (health.status !== 'ok') throw new Error(health.status);
      return health;
    },
    // Only this probe owns retries. Never replay another console request.
    networkMode: 'always',
    retry: HEALTH_RETRIES,
    retryDelay: 5_000,
    refetchOnReconnect: false,
    refetchOnWindowFocus: false,
    staleTime: POLL_MS,
    enabled: ({ state }) => visible && state.status !== 'error',
    refetchInterval: ({ state }) =>
      state.status === 'success' && state.fetchStatus === 'idle' ? POLL_MS : false,
  });

  // A routine poll keeps its last good result until a probe actually fails.
  const online = health.isSuccess && health.failureCount === 0 && !manual;
  const offline = health.isError && health.fetchStatus === 'idle' && !manual;
  const state = online ? 'online' : offline ? 'offline' : 'reconnecting';

  async function reconnect() {
    if (!visible || manual || health.fetchStatus !== 'idle') return;
    setManual(true);
    try {
      await health.refetch({ cancelRefetch: false });
    } finally {
      setManual(false);
    }
  }

  return {
    state,
    attempt: health.failureCount <= HEALTH_RETRIES ? health.failureCount : 0,
    reconnect,
  };
}
