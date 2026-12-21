import React from 'react';
import { THEMES, ThemeId, useTheme } from '../../theme/ThemeContext';

export const ThemeSwitcher: React.FC = () => {
  const { theme, themeId, setThemeId } = useTheme();

  return (
    <div className="inline-flex items-center gap-2 rounded-full border border-white/10 bg-black/45 px-3 py-1 backdrop-blur-md">
      <span className="hidden text-[11px] font-medium text-slate-300 lg:inline">{theme.label}</span>
      <div className="flex items-center gap-1.5">
        {(Object.keys(THEMES) as ThemeId[]).map((id) => {
          const t = THEMES[id];
          const active = id === themeId;
          return (
            <button
              key={id}
              type="button"
              title={t.label}
              aria-label={`Switch theme to ${t.label}`}
              onClick={() => setThemeId(id)}
              className={`h-4 w-4 cursor-pointer rounded-full transition ${
                active ? 'scale-115 ring-2 ring-white ring-offset-1 ring-offset-black' : 'opacity-70 hover:scale-110 hover:opacity-100'
              }`}
              style={{ backgroundColor: t.swatch }}
            />
          );
        })}
      </div>
    </div>
  );
};
