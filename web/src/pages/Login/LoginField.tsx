import { memo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Eye, EyeOff, KeyRound, LockKeyhole, UserRound } from 'lucide-react';
import { Input, Label } from '@/components/ui';

const fields = {
  username: { icon: UserRound, autoComplete: 'username' },
  password: { icon: LockKeyhole, autoComplete: 'current-password' },
  totp: { icon: KeyRound, autoComplete: 'one-time-code' },
};

export type LoginFieldName = keyof typeof fields;

type LoginFieldProps = {
  name: LoginFieldName;
  value: string;
  onChange: (name: LoginFieldName, value: string) => void;
  invalid: boolean;
};

export const LoginField = memo(function LoginField({ name, value, onChange, invalid }: LoginFieldProps) {
  const { t } = useTranslation();
  const [revealed, setRevealed] = useState(false);
  const { icon: Icon, autoComplete } = fields[name];
  const id = `login-${name}`;
  const toggleLabel = t(revealed ? 'setup.hidePassword' : 'setup.showPassword');

  return (
    <div className="signin-field">
      <Label htmlFor={id}>{t(`login.${name}`)}</Label>
      <div className="signin-input" onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setRevealed(false);
      }}>
        <Icon size={17} aria-hidden="true" />
        <Input
          id={id}
          type={name === 'password' && !revealed ? 'password' : 'text'}
          autoComplete={autoComplete}
          placeholder={name === 'totp' ? t('login.totpPlaceholder') : undefined}
          maxLength={name === 'totp' ? 6 : undefined}
          inputMode={name === 'totp' ? 'numeric' : undefined}
          autoCapitalize="none"
          spellCheck={false}
          aria-invalid={invalid}
          aria-describedby={invalid ? 'login-error' : undefined}
          value={value}
          onChange={(event) => onChange(name, event.target.value)}
        />
        {name === 'password' && (
          <button
            type="button"
            aria-label={toggleLabel}
            aria-controls={id}
            title={toggleLabel}
            onClick={() => setRevealed((visible) => !visible)}
          >
            {revealed ? <EyeOff size={17} /> : <Eye size={17} />}
          </button>
        )}
      </div>
    </div>
  );
});
