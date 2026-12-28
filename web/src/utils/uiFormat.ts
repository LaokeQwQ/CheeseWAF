export function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const index = Math.min(units.length - 1, Math.floor(Math.log2(Math.max(1, bytes)) / 10));
  return Number((bytes / 1024 ** index).toFixed(index ? 1 : 0)) + ' ' + units[index];
}

export function percent(part: number, total: number) {
  if (!total) return '—';
  const ratio = (100 * part) / total;
  if (ratio > 0 && ratio < 0.1) return '<0.1%';
  if (ratio < 100 && ratio > 99.9) return '>99.9%';
  return Number(ratio.toFixed(1)) + '%';
}
