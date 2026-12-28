type Step = { type: 'down' | 'move' | 'up'; x: number; y?: number; t: number };

// Keep actual changes spread over the entire interaction. Reserve the last slot
// for confirmation; never interpolate a missing movement or invent a pointer Y.
const MAX_POINTS = 64;

function validY(y?: number) {
  return y === undefined || (Number.isInteger(y) && y >= -2048 && y <= 4096);
}

export class SliderTrace {
  private readonly startedAt = performance.now();
  private points: Step[];
  private stride = 1;
  private movements = 0;

  constructor(x: number, y?: number) {
    this.points = [{ type: 'down', x, y, t: 0 }];
  }

  move(x: number, y?: number) {
    // Ignore out-of-bounds pointer excursions rather than fabricating a clipped position.
    if (!validY(y)) return;
    this.movements += 1;
    if (this.movements % this.stride !== 0) return;
    if (this.points.length >= MAX_POINTS - 1) {
      this.points = this.points.filter((_, index) => index % 2 === 0);
      this.stride *= 2;
      if (this.movements % this.stride !== 0) return;
    }
    this.points.push({ type: 'move', x, y, t: this.elapsed() });
  }

  confirm(x: number, minDragMs: number, y?: number) {
    if (!validY(this.points[0].y) || !validY(y)) return null;
    const elapsed = this.elapsed();
    const steps: Step[] = [...this.points, { type: 'up', x, y, t: elapsed }];
    if (x <= 0 || elapsed < minDragMs || new Set(steps.map((point) => point.x)).size < 3) return null;
    const track = JSON.stringify(steps);
    // The serialized points contain only ASCII keys and numbers.
    if (track.length > 4096) return null;
    return { x, drag_ms: elapsed, track };
  }

  private elapsed() {
    return Math.max(0, Math.round(performance.now() - this.startedAt));
  }
}
