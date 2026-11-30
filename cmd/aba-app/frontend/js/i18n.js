// The page's words, in the app's language (Info().lang: the one picked in
// Settings › Display, or the system's). Every sentence is a message in the
// catalogs (js/i18n/<lang>.js; English is the source and the fallback),
// written whole: words are never glued together in code.
//
// Messages are a small part of ICU MessageFormat:
//   {name}                                 a value (text, or a node: tx())
//   {n, plural, one {# bait} other {# baits}}   # is n, written the language's way
//   {os, select, darwin {…} linux {…} other {…}}   any value; os is always there
// A value that is a node (tx) puts the node itself in the sentence: a name in
// bold, a link. Nothing here parses markup: a message is text and values.
//
// English messages say "PC" and are turned into "Mac" / "computer" on those
// systems (os.js PC()); other languages say it with {os, select, …}.
import en from './i18n/en.js';
import { host, PC } from './os.js';

export const LANGS = ['en', 'es', 'pt-BR', 'fr', 'de'];
// What each language is called, in itself (Settings › Display).
export const NATIVE = { en: 'English', es: 'Español', 'pt-BR': 'Português (Brasil)', fr: 'Français', de: 'Deutsch' };

let lang = 'en', cat = en;
const parsed = new Map();

export const language = () => lang;

// Each catalog by name, so a bundler (the website's demo) finds them all;
// only the one in use is loaded.
const CATALOGS = { es: () => import('./i18n/es.js'), 'pt-BR': () => import('./i18n/pt-BR.js'), fr: () => import('./i18n/fr.js'), de: () => import('./i18n/de.js') };

// setLanguage(lang): loads its catalog (js/i18n/<lang>.js); English if
// there's none or it can't be loaded.
export async function setLanguage(l) {
  if (!CATALOGS[l]) { lang = 'en'; cat = en; }
  else {
    try { cat = (await CATALOGS[l]()).default; lang = l; }
    catch (e) { console.warn('no catalog for ' + l + ':', e); lang = 'en'; cat = en; }
  }
  parsed.clear(); plurals = null; numbers.clear();
  document.documentElement.lang = lang;
}

/* ---------------- the messages ---------------- */
function parse(s) {
  let i = 0;
  function nodes(stop) {
    const out = []; let text = '';
    while (i < s.length) {
      const c = s[i];
      if (c === '}' && stop) break;
      if (c === '{') { if (text) { out.push(text); text = ''; } out.push(arg()); continue; }
      if (c === '#' && stop === '#') { if (text) { out.push(text); text = ''; } out.push({ hash: true }); i++; continue; }
      text += c; i++;
    }
    if (text) out.push(text);
    return out;
  }
  function word() { const m = /^\s*([\w-]+|=\d+)\s*/.exec(s.slice(i)); if (!m) throw new Error('bad message: ' + s); i += m[0].length; return m[1]; }
  function arg() {
    i++; const name = word();
    if (s[i] === '}') { i++; return { name }; }
    if (s[i] !== ',') throw new Error('bad message: ' + s);
    i++; const type = word(); if (s[i] !== ',') throw new Error('bad message: ' + s); i++;
    const opts = {};
    while (true) {
      while (/\s/.test(s[i])) i++;
      if (s[i] === '}') { i++; break; }
      const key = word(); if (s[i] !== '{') throw new Error('bad message: ' + s); i++;
      opts[key] = nodes(type === 'plural' ? '#' : true); if (s[i] !== '}') throw new Error('bad message: ' + s); i++;
    }
    return { name, type, opts };
  }
  return nodes(false);
}

let plurals = null;
const pluralOf = n => { if (!plurals) plurals = new Intl.PluralRules(lang); return plurals.select(n); };
const numbers = new Map();
// num(n, digits): a number the language's way (1,234.5 / 1.234,5 / 1 234,5).
export function num(n, max = 0, min = 0) {
  const k = max + ':' + min; let f = numbers.get(k);
  if (!f) { f = new Intl.NumberFormat(lang === 'en' ? 'en-US' : lang, { maximumFractionDigits: max, minimumFractionDigits: min }); numbers.set(k, f); }
  return f.format(Number(n) || 0);
}

function render(ast, p, out, n) {
  for (const x of ast) {
    if (typeof x === 'string') out.push(lang === 'en' && host.os !== 'windows' ? PC(x) : x); // (English: "PC" in the system's word, in the message's own text only)
    else if (x.hash) out.push(num(n));
    else if (!x.type) {
      let v = p[x.name];
      // {pc} and {thisPc}: the machine in the language's words ("PC", "Mac", "equipo"; "ce PC", "cet ordinateur")
      if (v == null && (x.name === 'pc' || x.name === 'thisPc')) v = t(x.name === 'pc' ? 'word.pc' : 'word.thisPc');
      out.push(v == null ? '' : typeof v === 'number' ? num(v) : v);
    }
    else {
      const v = p[x.name];
      let branch;
      if (x.type === 'plural') {
        const k = Number(v) || 0;
        branch = x.opts['=' + k] || x.opts[pluralOf(k)] || x.opts.other;
        if (branch) render(branch, p, out, k);
      } else {
        branch = x.opts[String(v)] || x.opts.other;
        if (branch) render(branch, p, out, n);
      }
    }
  }
  return out;
}

function message(key) {
  let m = parsed.get(key); if (m) return m;
  let src = cat[key];
  if (src == null) { src = en[key]; if (src == null) { console.warn('i18n: no message ' + key); src = key; } }
  m = parse(String(src)); parsed.set(key, m); return m;
}

// tx(key, values): the message as a list of text and nodes (for h()/fill()).
export function tx(key, p = {}) {
  return render(message(key), { os: host.os, ...p }, [], 0);
}

// t(key, values): the message as text (values that are nodes become their text).
export function t(key, p) { return tx(key, p).map(x => typeof x === 'string' ? x : x && x.textContent || '').join(''); }

// has(key): the language (or English) has this message.
export const has = key => key in cat || key in en;

/* ---------------- days and times ---------------- */
const dtf = new Map();
function fmt(opts) {
  const k = JSON.stringify(opts); let f = dtf.get(k);
  if (!f) { f = new Intl.DateTimeFormat(lang === 'en' ? 'en-US' : lang, opts); dtf.set(k, f); }
  return f;
}
// "Nov 19" / "19 nov" / "19. Nov."; with the year when it isn't this year.
export const monthDay = (d, withYear) => fmt(withYear ? { month: 'short', day: 'numeric', year: 'numeric' } : { month: 'short', day: 'numeric' }).format(d);
// "Nov" / "nov" (the History calendar's columns)
export const monthShort = d => fmt({ month: 'short' }).format(d).replace(/\.$/, '');
// "Friday, November 27" (the phone pictures)
export const longDay = d => fmt({ weekday: 'long', month: 'long', day: 'numeric' }).format(d);
// "Mon" (the calendar's rows)
export const weekdayShort = d => fmt({ weekday: 'short' }).format(d).replace(/\.$/, '');

/* ---------------- what ABA's service and CLI wrote ---------------- */
// goT(s): a sentence or name that came from Go (the service, the CLI), in
// English: the language's words for it when the catalog has them (the key
// is "go:" and the English, exactly), else as it is.
// On a Mac or Linux the Go words say "Mac" or "computer" where Windows' say
// "PC": the catalog has the Windows words, and says the machine with
// {os, select, …}.
export function goT(s) {
  if (lang === 'en' || typeof s !== 'string') return s;
  let k = 'go:' + s;
  if (!(k in cat) && host.os !== 'windows') k = 'go:' + s.replace(host.os === 'darwin' ? /\bMac\b/g : /\bcomputer\b/g, 'PC');
  return k in cat ? t(k) : s;
}
// goN(s): the same, as a node marked as English when it stays English (a
// screen reader then reads it as English).
export function goN(s) {
  const w = goT(s);
  if (lang === 'en' || w !== s || !/[A-Za-z]{2}/.test(s)) return w;
  const sp = document.createElement('span'); sp.lang = 'en'; sp.textContent = s; return sp;
}
