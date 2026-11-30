// The theme: ABA's own dark look, a light one, or whichever the system uses
// (Settings › Display; Info().prefs.theme). The page's colours are tokens in
// style.css (:root and :root[data-theme=light]); what the code paints itself
// (the 3D icons, a tile's glow, a chart's bars) goes through shade(), which
// gives the light theme's colour for each of the dark theme's, and paint(),
// which repaints it when the theme changes.

// The dark palette's colours (icons.js COLORS and a few of their own) and
// what each is in the light theme: deeper, so they read on white (charts and
// icons at 3:1 or more against the light background, WCAG 1.4.11).
const LIGHT = {
  '#6ee7a0': '#23955a', '#a6dbff': '#3882c4', '#ffcf66': '#b8790a', '#ff5545': '#e2402c', '#eef1ec': '#5c6962',
  '#8fe3d2': '#1b8c79', '#8d978f': '#a7b0aa', '#b9ffd6': '#36c27c', '#ff8fb1': '#df4f7c', '#57c487': '#1f8a52',
};

let pref = 'system', light = false, sys = null;
const subs = [];
const media = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: light)') : null;

export const isLight = () => light;
export const themePref = () => pref;

// shade(c): c as the current theme draws it.
export function shade(c) {
  if (!light || typeof c !== 'string') return c;
  return LIGHT[c.toLowerCase()] || c;
}

// paint(el, prop, color): a colour set from code (a CSS property or custom
// property) that follows the theme.
export function paint(el, prop, color) {
  el.dataset.tc = prop + '|' + color;
  el.style.setProperty(prop, shade(color));
  return el;
}

// onTheme(f): f(light) after each change.
export function onTheme(f) { subs.push(f); }

function systemLight() {
  if (sys === 'light' || sys === 'dark') return sys === 'light';
  return !!(media && media.matches);
}

function apply() {
  const want = pref === 'light' || (pref === 'system' && systemLight());
  const root = document.documentElement;
  root.dataset.theme = want ? 'light' : 'dark';
  if (want === light) return;
  light = want;
  for (const el of document.querySelectorAll('[data-tc]')) {
    const [prop, color] = el.dataset.tc.split('|');
    el.style.setProperty(prop, shade(color));
  }
  for (const f of subs) { try { f(light); } catch (e) { console.warn('theme:', e); } }
}

// setTheme('system' | 'dark' | 'light'). systemTheme: what Go says the
// system uses, where the page can't tell (Linux); else the page asks.
export function setTheme(p, systemTheme) {
  pref = p === 'light' || p === 'dark' ? p : 'system';
  if (systemTheme !== undefined) sys = systemTheme || null;
  apply();
}

if (media) {
  const follow = () => { if (pref === 'system' && !sys) apply(); };
  if (media.addEventListener) media.addEventListener('change', follow); else if (media.addListener) media.addListener(follow);
}
// Until Info() says otherwise: the system's (the page's first frame).
apply();
