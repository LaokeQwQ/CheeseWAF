import { useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { PanelTopClose, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui';
import { AI_FAB_SIZE, clampFabPosition, loadFabPosition, saveFabPosition, type FabPosition } from './aiFabPosition';
import './AssistantDock.css';

type AIAssistantFabProps = {
  label: string;
  loading?: boolean;
  busy?: boolean;
  expanded?: boolean;
  controls?: string;
  onActivate: () => void;
  children?: ReactNode;
};

type Drag = { id: number; x: number; y: number; origin: FabPosition; moved: boolean };

function buttonOrigin(button: HTMLButtonElement): FabPosition {
  const rect = button.getBoundingClientRect();
  return { left: rect.left + (rect.width - AI_FAB_SIZE) / 2, top: rect.top + (rect.height - AI_FAB_SIZE) / 2 };
}

export default function AIAssistantFab({
  label, loading = false, busy = false, expanded = false, controls, onActivate, children,
}: AIAssistantFabProps) {
  const { t } = useTranslation();
  const [position, setPosition] = useState(loadFabPosition);
  const floating = position !== null;
  const [preview, setPreview] = useState<FabPosition | null>(null);
  const dock = useRef<HTMLSpanElement>(null);
  const toolbarBottom = useRef(0);
  const trigger = useRef<HTMLButtonElement>(null);
  const drag = useRef<Drag | null>(null);
  const suppressClick = useRef(false);
  const wasExpanded = useRef(false);
  const focusMovedButton = useRef(false);

  // Read the actual responsive toolbar before painting restored coordinates.
  // Cache it so a drag does not force a layout on every pointer movement.
  useLayoutEffect(() => {
    const toolbar = dock.current?.closest('header');
    function resize() {
      const bottom = toolbar?.getBoundingClientRect().bottom ?? 0;
      toolbarBottom.current = bottom;
      const constrain = (current: FabPosition | null) => current && clampFabPosition(current, bottom);
      setPosition(constrain);
      setPreview(constrain);
    }
    resize();
    const observer = new ResizeObserver(resize);
    if (toolbar) observer.observe(toolbar);
    window.addEventListener('resize', resize);
    return () => {
      observer.disconnect();
      window.removeEventListener('resize', resize);
    };
  }, []);

  useLayoutEffect(() => {
    if (focusMovedButton.current || (wasExpanded.current && !expanded)) {
      trigger.current?.focus({ preventScroll: true });
      focusMovedButton.current = false;
    } else if (expanded && controls) {
      document.getElementById(controls)?.focus({ preventScroll: true });
    }
    wasExpanded.current = expanded;
  }, [expanded, controls, floating]);

  function moveTo(next: FabPosition | null) {
    if (next) next = clampFabPosition(next, toolbarBottom.current);
    if (Boolean(next) !== floating) focusMovedButton.current = true;
    setPosition(next);
    saveFabPosition(next);
  }

  function beginDrag(event: PointerEvent<HTMLButtonElement>) {
    if (event.button !== 0 || drag.current) return;
    suppressClick.current = false;
    drag.current = {
      id: event.pointerId, x: event.clientX, y: event.clientY,
      origin: buttonOrigin(event.currentTarget), moved: false,
    };
    event.currentTarget.setPointerCapture?.(event.pointerId);
  }

  function moveDrag(event: PointerEvent<HTMLButtonElement>) {
    const active = drag.current;
    if (!active || active.id !== event.pointerId) return;
    const dx = event.clientX - active.x;
    const dy = event.clientY - active.y;
    if (!active.moved && Math.hypot(dx, dy) < 6) return;
    active.moved = true;
    suppressClick.current = true;
    setPreview(clampFabPosition({ left: active.origin.left + dx, top: active.origin.top + dy }, toolbarBottom.current));
  }

  function finishDrag(event: PointerEvent<HTMLButtonElement>) {
    const active = drag.current;
    if (!active || active.id !== event.pointerId) return;
    drag.current = null;
    setPreview(null);
    if (!active.moved || event.type !== 'pointerup') return;
    const target = dock.current?.getBoundingClientRect();
    const inside = target && event.clientX >= target.left - 10 && event.clientX <= target.right + 10
      && event.clientY >= target.top - 10 && event.clientY <= target.bottom + 10;
    moveTo(inside ? null : {
      left: active.origin.left + event.clientX - active.x,
      top: active.origin.top + event.clientY - active.y,
    });
  }

  function handleKeys(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key === 'Escape') {
      if (drag.current) {
        drag.current = null;
        setPreview(null);
      } else if (expanded) onActivate();
      return;
    }
    if (!event.shiftKey || drag.current) return;
    if (event.key === 'Home') {
      event.preventDefault();
      moveTo(null);
      return;
    }
    const step = 32;
    const next = position ? { ...position } : buttonOrigin(event.currentTarget);
    switch (event.key) {
      case 'ArrowDown': next.top += step; break;
      case 'ArrowUp': next.top -= step; break;
      case 'ArrowLeft': next.left -= step; break;
      case 'ArrowRight': next.left += step; break;
      default: return;
    }
    event.preventDefault();
    moveTo(next);
  }

  const button = (
    <Button
      ref={trigger}
      type="button"
      aria-label={label}
      title={label + ' · ' + t('assistant.dragHint')}
      aria-expanded={expanded}
      aria-haspopup="dialog"
      aria-controls={controls}
      aria-keyshortcuts="Shift+ArrowUp Shift+ArrowDown Shift+ArrowLeft Shift+ArrowRight Shift+Home"
      className={position ? 'assistant-float' : 'console-tool console-assistant'}
      variant="ghost"
      size="icon"
      loading={loading}
      data-working={busy}
      data-moving={Boolean(preview)}
      style={position ?? undefined}
      onPointerDown={beginDrag}
      onPointerMove={moveDrag}
      onPointerUp={finishDrag}
      onPointerCancel={finishDrag}
      onLostPointerCapture={finishDrag}
      onKeyDown={handleKeys}
      onClick={(event) => {
        if (!suppressClick.current || event.detail === 0) onActivate();
        suppressClick.current = false;
      }}
    >
      {!loading && <Sparkles aria-hidden="true" />}
    </Button>
  );

  // Leave the original button mounted during the entire gesture: replacing it
  // with a portal on pointermove would lose touch capture before pointerup.
  return (
    <>
      <span ref={dock} className="assistant-dock" data-dragging={Boolean(preview)}>
        {position ? (
          <button
            className="console-tool assistant-dock-reset"
            type="button"
            title={t('assistant.dock')}
            aria-label={t('assistant.dock')}
            onClick={() => moveTo(null)}
          >
            <PanelTopClose size={18} aria-hidden="true" />
          </button>
        ) : button}
      </span>
      {typeof document !== 'undefined' && createPortal(
        <div className="assistant-portal" data-docked={!position}>
          {position && button}
          {preview && <span className="assistant-float assistant-drag-preview" style={preview} aria-hidden="true"><Sparkles /></span>}
          {children}
        </div>,
        document.body,
      )}
    </>
  );
}
