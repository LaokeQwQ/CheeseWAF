import { useEffect, useRef, useState } from 'react';
import { usePageVisibility } from '../../hooks/usePollingVisibility';
import { createGlobe } from './globe';

const frameInterval = 1000 / 24;

export function LoginGlobe({ reducedMotion, paused = false }: { reducedMotion: boolean; paused?: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const globe = useRef<ReturnType<typeof createGlobe>>(undefined);
  const elapsed = useRef(0);
  const visible = usePageVisibility();
  const [onScreen, setOnScreen] = useState(false);

  useEffect(() => {
    const target = canvas.current;
    if (!target) return;
    if (typeof IntersectionObserver === 'undefined') {
      const checkSize = () => setOnScreen(target.clientWidth > 0);
      checkSize();
      window.addEventListener('resize', checkSize);
      return () => window.removeEventListener('resize', checkSize);
    }
    const observer = new IntersectionObserver(([entry]) => setOnScreen(entry.isIntersecting));
    observer.observe(target);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!visible || !onScreen || !canvas.current) return;
    const renderer = (globe.current ??= createGlobe(canvas.current));
    if (!renderer) return;
    // Paint once, including in reduced motion, and stay sharp if display density changes.
    const resize = () => renderer.resize(window.devicePixelRatio, elapsed.current);
    resize();
    window.addEventListener('resize', resize);
    return () => window.removeEventListener('resize', resize);
  }, [onScreen, visible]);

  useEffect(() => {
    const renderer = globe.current;
    if (!renderer || !visible || !onScreen || paused || reducedMotion) return;

    // Keep the globe at the same longitude across pauses and background tabs.
    let last = performance.now();
    let next = last + frameInterval;
    let frame: number;
    const tick = (now: number) => {
      if (now >= next) {
        elapsed.current += Math.min(now - last, 100) / 1000;
        renderer.paint(elapsed.current);
        last = now;
        next += frameInterval;
        if (next <= now) next = now + frameInterval;
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [onScreen, paused, reducedMotion, visible]);

  return (
    <div className="signin-drawing" aria-hidden="true">
      <canvas ref={canvas} width={414} height={360} />
    </div>
  );
}
