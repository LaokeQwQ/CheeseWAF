export type FabPosition = {
  left: number;
  top: number;
};

export const AI_FAB_SIZE = 46;
export const AI_FAB_MARGIN = 12;
export const AI_FAB_POS_KEY = 'cheesewaf-ai-fab-pos';

export function clampFabPosition(pos: FabPosition, toolbarBottom = 0): FabPosition {
  if (typeof window === 'undefined') {
    return pos;
  }
  const minTop = Math.max(0, toolbarBottom) + AI_FAB_MARGIN;
  const maxLeft = Math.max(AI_FAB_MARGIN, window.innerWidth - AI_FAB_SIZE - AI_FAB_MARGIN);
  const maxTop = Math.max(minTop, window.innerHeight - AI_FAB_SIZE - AI_FAB_MARGIN);
  return {
    left: Math.min(maxLeft, Math.max(AI_FAB_MARGIN, pos.left)),
    top: Math.min(maxTop, Math.max(minTop, pos.top)),
  };
}

export function loadFabPosition(): FabPosition | null {
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(AI_FAB_POS_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<FabPosition>;
    if (typeof parsed.left !== 'number' || typeof parsed.top !== 'number') {
      return null;
    }
    if (!Number.isFinite(parsed.left) || !Number.isFinite(parsed.top)) {
      return null;
    }
    return clampFabPosition({ left: parsed.left, top: parsed.top });
  } catch {
    return null;
  }
}

/** Missing coordinates always mean the button lives in the toolbar. */
export function saveFabPosition(pos: FabPosition | null) {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    if (pos) {
      window.localStorage.setItem(AI_FAB_POS_KEY, JSON.stringify(clampFabPosition(pos)));
    } else {
      window.localStorage.removeItem(AI_FAB_POS_KEY);
    }
  } catch {
    // ignore quota / private mode
  }
}
