type Preference = 'theme' | 'language';
type Commit = (native: boolean) => void;

// Every selector (sign-in, setup, top bar and settings) shares one transition.
// Use the trigger that just regained focus when a select menu closed.
function setRevealOrigin(root: HTMLElement) {
  const trigger = document.querySelector('[data-preference="theme"]:focus')
    ?? document.querySelector('[data-preference="theme"]');
  const box = trigger?.getBoundingClientRect();
  const x = box ? box.left + box.width / 2 : innerWidth - 48;
  const y = box ? box.top + box.height / 2 : 32;
  const radius = Math.ceil(Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)));
  root.style.setProperty('--reveal-center', x + 'px ' + y + 'px');
  root.style.setProperty('--reveal-radius', radius + 'px');
}

export function presentPreference(kind: Preference, commit: Commit) {
  const root = document.documentElement;
  if (document.hidden || window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    commit(false);
    return;
  }

  if (typeof document.startViewTransition !== 'function') {
    // Theme interpolation on older engines is handled by applyTheme.
    commit(false);
    if (kind === 'theme') return;
    root.classList.add('language-transition-in');
    const clear = () => root.classList.remove('language-transition-in');
    const timer = window.setTimeout(clear, 450);
    return () => { window.clearTimeout(timer); clear(); };
  }

  let disposed = false;
  let transition: ViewTransition | undefined;
  const clear = () => {
    if (root.dataset.preferenceMotion !== kind) return;
    delete root.dataset.preferenceMotion;
    root.style.removeProperty('--reveal-center');
    root.style.removeProperty('--reveal-radius');
  };
  // Give the closing menu a frame to restore focus before taking a snapshot.
  const frame = requestAnimationFrame(() => {
    root.dataset.preferenceMotion = kind;
    if (kind === 'theme') setRevealOrigin(root);
    try {
      transition = document.startViewTransition(() => {
        if (!disposed) commit(true);
      });
      // Rapid changes and hidden tabs can cause a valid transition to be skipped.
      void transition.ready.catch(() => {});
      const finish = () => { if (!disposed) clear(); };
      void transition.finished.then(finish, finish);
    } catch {
      clear();
      commit(false);
    }
  });
  return () => {
    disposed = true;
    cancelAnimationFrame(frame);
    transition?.skipTransition();
    if (transition) clear();
  };
}
