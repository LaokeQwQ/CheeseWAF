export type TimeWindow = { start: number; end: number };

const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

export function readTimeWindow(params: URLSearchParams): TimeWindow | undefined {
  const from = params.get('start');
  const to = params.get('end');
  // A shared link must include its timezone. Never convert an invalid or
  // half-specified range into local midnight.
  if (!from || !to || !timestamp.test(from) || !timestamp.test(to)) return;
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (Number.isFinite(start) && Number.isFinite(end) && end > start) return { start, end };
}

export function timeParams({ start, end }: TimeWindow) {
  return { start: new Date(start).toISOString(), end: new Date(end).toISOString() };
}
