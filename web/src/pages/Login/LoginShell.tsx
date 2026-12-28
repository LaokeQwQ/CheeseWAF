import { memo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Droplets, Heart, Languages, Leaf, Monitor, Moon, Paintbrush, Sun, type LucideIcon } from 'lucide-react';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui';
import BrandLogo from '../../components/BrandLogo';
import { useAppStore } from '../../stores';
import { ensureLanguage } from '../../i18n';
import { themeOptions, type ThemeName } from '../../themes/tokens';
import { LoginGlobe } from './LoginGlobe';
import './login.css';

const themeIcons: Record<ThemeName, LucideIcon> = {
  system: Monitor,
  light: Sun,
  dark: Moon,
  blackGold: Paintbrush,
  blueWhite: Droplets,
  pinkWhite: Heart,
  mikuGreen: Leaf,
};

const LoginPreferences = memo(function LoginPreferences() {
  const { t } = useTranslation();
  const theme = useAppStore((state) => state.theme);
  const language = useAppStore((state) => state.language);
  const setTheme = useAppStore((state) => state.setTheme);
  const setLanguage = useAppStore((state) => state.setLanguage);
  const activeTheme = themeOptions.find((option) => option.value === theme)?.value ?? 'light';
  const ThemeIcon = themeIcons[activeTheme];

  return (
    <div className="auth-toolbar signin-preferences" role="group" aria-label={`${t('system.theme')} / ${t('system.language')}`}>
      <Select value={activeTheme} onValueChange={(value) => {
        const next = themeOptions.find((option) => option.value === value);
        if (next) setTheme(next.value);
      }}>
        <SelectTrigger data-preference="theme" aria-label={t('system.theme')}>
          <ThemeIcon size={16} aria-hidden="true" />
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper" sideOffset={4} align="end">
          {themeOptions.map((option) => {
            const Icon = themeIcons[option.value];
            return (
              <SelectItem key={option.value} value={option.value} icon={<Icon size={15} aria-hidden="true" />} className="min-h-9 gap-2">
                {t(option.labelKey)}
              </SelectItem>
            );
          })}
        </SelectContent>
      </Select>
      <Select
        value={language === 'en-US' ? 'en-US' : 'zh-CN'}
        onValueChange={(value) => {
          if (value === 'zh-CN' || value === 'en-US') setLanguage(value);
        }}
        onOpenChange={(open) => {
          if (open) void ensureLanguage(language === 'zh-CN' ? 'en-US' : 'zh-CN');
        }}
      >
        <SelectTrigger aria-label={t('system.language')}>
          <Languages size={16} aria-hidden="true" />
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper" sideOffset={4} align="end">
          <SelectItem value="zh-CN" className="min-h-9">中文</SelectItem>
          <SelectItem value="en-US" className="min-h-9">English</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );
});

// Username edits and slider movement do not need to re-render the globe.
type LoginIdentityProps = { illustrated: boolean; reducedMotion: boolean; pauseGlobe: boolean };

const LoginIdentity = memo(function LoginIdentity({ illustrated, reducedMotion, pauseGlobe }: LoginIdentityProps) {
  const { t } = useTranslation();
  return (
    <div className="signin-identity">
      <div className="signin-wordmark"><BrandLogo alt="" />{t('login.title')}</div>
      {illustrated && (
        <>
          <span className="signin-product">{t('login.productType')}</span>
          <LoginGlobe reducedMotion={reducedMotion} paused={pauseGlobe} />
        </>
      )}
    </div>
  );
});

type LoginShellProps = {
  children: ReactNode;
  background?: ReactNode;
  reducedMotion: boolean;
  pauseGlobe: boolean;
  copyright: string;
  version?: string;
  loadMs: number | null;
};

export function LoginShell({ children, background, copyright, version, loadMs, reducedMotion, pauseGlobe }: LoginShellProps) {
  const { t } = useTranslation();
  return (
    <main className={background ? 'auth-screen signin auth-screen-media' : 'auth-screen signin signin-illustrated'}>
      {background}
      {background && <div className="auth-background-shade" />}
      <LoginPreferences />
      <div className="auth-stack signin-frame">
        <LoginIdentity illustrated={!background} reducedMotion={reducedMotion} pauseGlobe={pauseGlobe} />
        <section className="signin-content" aria-labelledby="signin-title">
          <h1 id="signin-title">{t('login.heading')}</h1>
          {children}
        </section>
      </div>
      <footer className="auth-footer signin-footer">
        {copyright && <p className="auth-footer-copyright">{copyright}</p>}
        {version && <p className="auth-footer-version">{t('login.productVersion', { version })}</p>}
        <span>{loadMs == null ? t('login.loading') : t('login.loadTime', { ms: loadMs })}</span>
      </footer>
    </main>
  );
}
