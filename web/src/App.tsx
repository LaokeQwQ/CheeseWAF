import { useEffect, useRef } from 'react';
import { flushSync } from 'react-dom';
import { BrowserRouter } from 'react-router';
import { QueryClientProvider } from '@tanstack/react-query';
import { TooltipProvider, Toaster } from '@/components/ui';
import AppRoutes from './routes';
import i18n, { ensureLanguage } from './i18n';
import { applyTheme, loadThemeStyles, resolveTheme } from './themes';
import { themeAttribute } from './themes/tokens';
import { presentPreference } from './themes/preferenceMotion';
import { useAppStore } from './stores';
import { queryClient } from './queryClient';

export default function App() {
  const theme = useAppStore((state) => state.theme);
  const language = useAppStore((state) => state.language);
  const hasAppliedThemeRef = useRef(false);
  const hasAppliedLanguageRef = useRef(false);

  useEffect(() => {
    let disposed = false;
    let sequence = 0;
    let stop: (() => void) | undefined;
    const apply = async () => {
      const current = ++sequence;
      const resolved = resolveTheme(theme);
      stop?.();
      try {
        await loadThemeStyles(resolved);
      } catch {
        return;
      }
      if (disposed || current !== sequence) return;
      if (hasAppliedThemeRef.current && document.documentElement.dataset.theme !== themeAttribute[resolved]) {
        stop = presentPreference('theme', (native) => applyTheme(resolved, !native));
      } else {
        applyTheme(resolved);
      }
      hasAppliedThemeRef.current = true;
    };
    void apply();
    const media = theme === 'system' ? window.matchMedia?.('(prefers-color-scheme: dark)') : undefined;
    media?.addEventListener?.('change', apply);
    return () => {
      disposed = true;
      stop?.();
      media?.removeEventListener?.('change', apply);
    };
  }, [theme]);

  useEffect(() => {
    let disposed = false;
    let stop: (() => void) | undefined;
    const root = document.documentElement;
    // Load first so neither snapshot ever shows untranslated keys. The bundle
    // is now in memory, so i18next can notify React in the same commit.
    void ensureLanguage(language).then(() => {
      if (disposed) return;
      const apply = () => {
        root.lang = language === 'zh-CN' ? 'zh-CN' : 'en';
        void i18n.changeLanguage(language);
      };
      if (hasAppliedLanguageRef.current && i18n.language !== language) {
        stop = presentPreference('language', () => flushSync(apply));
      } else {
        apply();
      }
      hasAppliedLanguageRef.current = true;
    }, () => {
      if (disposed) return;
      // Leave the last working translation visible if a lazy chunk fails.
      const fallback = i18n.resolvedLanguage === 'en-US' ? 'en-US' : 'zh-CN';
      if (fallback !== language) useAppStore.getState().setLanguage(fallback);
    });
    return () => {
      disposed = true;
      stop?.();
    };
  }, [language]);

  return (
    <TooltipProvider delayDuration={200}>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
        <Toaster richColors position="top-right" />
      </QueryClientProvider>
    </TooltipProvider>
  );
}
