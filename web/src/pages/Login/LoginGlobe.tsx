import { useEffect, useRef, useState } from 'react';
import { usePageVisibility } from '../../hooks/usePollingVisibility';
import { createGlobe } from './globe';

export function LoginGlobe({ reducedMotion }: { reducedMotion: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const draw = useRef<ReturnType<typeof createGlobe>>(undefined);
  const elapsed = useRef(0);
  const visible = usePageVisibility();
  const [onScreen, setOnScreen] = useState(false);

  useEffect(() => {
    const target = canvas.current;
    if (!target) return;
    if (typeof IntersectionObserver === 'undefined') {
      setOnScreen(target.clientWidth > 0);
      return;
    }
    const observer = new IntersectionObserver(([entry]) => setOnScreen(entry.isIntersecting));
    observer.observe(target);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!visible || !onScreen || !canvas.current) return;
    const paint = (draw.current ??= createGlobe(canvas.current));
    if (!paint) return;
    const paintFrame = (seconds: number) => {
      canvas.current?.setAttribute('data-globe-rotation', seconds.toFixed(3));
      paint(seconds);
    };
    paintFrame(elapsed.current);
    if (reducedMotion) return;

    // Keep the globe at the same longitude across pauses and background tabs.
    let last = performance.now();
    let next = last;
    let frame: number;
    const tick = (now: number) => {
      if (now >= next) {
        elapsed.current += Math.min(now - last, 100) / 1000;
        paintFrame(elapsed.current);
        last = now;
        next = Math.max(next + 1000 / 24, now);
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [onScreen, reducedMotion, visible]);

  return (
    <div className="signin-drawing" aria-hidden="true">
      <canvas ref={canvas} width={828} height={720} />
    </div>
  );
}
