// DOM helpers. The one rule of this page: nothing that parses markup is ever
// used. Every string shown may come from a caught program (its file name,
// its command line, the address it sends to), so text goes in as text nodes
// and elements are made one by one.

export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
export const lerp = (a, b, k) => a + (b - a) * k;
export const sleep = ms => new Promise(r => setTimeout(r, ms));

const SVGNS = 'http://www.w3.org/2000/svg';
// Attributes h() may set. No style strings, no handlers, nothing that takes a URL.
const ATTR = new Set(['id', 'role', 'tabindex', 'title', 'type', 'disabled', 'hidden', 'for', 'lang', 'dir',
  'placeholder', 'autocomplete', 'spellcheck', 'maxlength', 'inputmode', 'min', 'max', 'step']);

function append(el, kids) {
  for (const k of kids) {
    if (k == null || k === false || k === '') continue;
    if (Array.isArray(k)) append(el, k);
    else el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

function apply(el, props) {
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') { for (const c of String(v).split(/\s+/)) if (c) el.classList.add(c); }
    else if (k === 'text') el.textContent = String(v);
    else if (k === 'on') { for (const [e, fn] of Object.entries(v)) el.addEventListener(e, fn); }
    else if (k === 'vars' || k === 'style') { for (const [p, val] of Object.entries(v)) if (val != null) el.style.setProperty(p, String(val)); }
    else if (k === 'data') { for (const [p, val] of Object.entries(v)) if (val != null) el.dataset[p] = String(val); }
    else if (ATTR.has(k) || k.startsWith('aria-')) el.setAttribute(k, v === true ? '' : String(v));
    else throw new Error('h(): attribute not allowed: ' + k);
  }
}

// h('button.btn.sm#id', {on:{click}}, 'text', child…): tag, classes and id
// from the first word; children are nodes or plain text.
export function h(spec, props, ...kids) {
  const m = /^([a-z0-9]+)?((?:[.#][\w-]+)*)$/i.exec(spec);
  if (!m) throw new Error('h(): bad spec ' + spec);
  const el = document.createElement(m[1] || 'div');
  for (const part of m[2].match(/[.#][\w-]+/g) || []) {
    if (part[0] === '.') el.classList.add(part.slice(1)); else el.id = part.slice(1);
  }
  if (props instanceof Node || typeof props !== 'object' || props === null || Array.isArray(props)) { kids.unshift(props); props = null; }
  if (props) apply(el, props);
  return append(el, kids);
}

// s('path', {d: '…'}): an SVG element. Attributes are numbers and fixed
// strings from this code; text goes in as a child.
export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (/^on|href|style/i.test(k)) throw new Error('s(): attribute not allowed: ' + k);
    if (k === 'class') el.setAttribute('class', String(v)); else el.setAttribute(k, String(v));
  }
  return append(el, kids);
}

export const clear = el => { el.replaceChildren(); return el; };
export const fill = (el, ...kids) => { el.replaceChildren(); return append(el, kids); };

/* ---------------- words for numbers and times ---------------- */
// (the words are messages: js/i18n.js; numbers and dates the language's way)
import { t, num, monthDay, monthShort } from './i18n.js';
export const monthName = i => monthShort(new Date(2026, i, 15));
const pad = n => String(n).padStart(2, '0');
export const date = v => { if (!v) return null; const d = new Date(v); return isNaN(d) ? null : d; };

// The app's idea of "now": the real clock, or the fixture's (development).
let nowOffset = 0;
export const setNow = v => { const d = date(v); nowOffset = d ? d.getTime() - Date.now() : 0; };
export const now = () => new Date(Date.now() + nowOffset);

export function bytes(n) {
  n = Number(n) || 0;
  if (n < 1000) return t('size.bytes', { n });
  const u = ['KB', 'MB', 'GB', 'TB']; let i = -1; let x = n;
  do { x /= 1024; i++; } while (x >= 999.5 && i < u.length - 1);
  const v = x >= 100 ? num(Math.round(x)) : x >= 10 ? (x % 1 > .05 ? num(x, 1, 1) : num(Math.round(x))) : num(x, 1);
  return t('size.' + u[i], { v });
}

// "−1.8 s", "0", "+0.12 s", "+3 min": a moment relative to the bait.
export function offset(ms) {
  if (!ms) return '0';
  const a = Math.abs(ms), sign = ms < 0 ? '−' : '+';
  if (a < 995) return sign + t('time.s', { v: num(a / 1000, 2) });
  if (a < 60000) return sign + t('time.s', { v: num(a / 1000, 1) });
  if (a < 3600000) return sign + t('time.min', { v: num(Math.round(a / 60000)) });
  return sign + t('time.h', { v: num(Math.round(a / 3600000)) });
}

// "1.9 s", "3 minutes", "2 hours": how long something lasted.
export function span(ms, long = false) {
  const a = Math.abs(ms);
  if (a < 995) { const v = num(a / 1000, 2); return long ? t('time.seconds', { v, n: +(a / 1000).toFixed(2) }) : t('time.s', { v }); }
  if (a < 60000) { const x = a < 9950 ? +(a / 1000).toFixed(1) : Math.round(a / 1000); const v = num(x, 1); return long ? t('time.seconds', { v, n: x }) : t('time.s', { v }); }
  if (a < 3600000) { const n = Math.round(a / 60000); return long ? t('time.minutes', { n }) : t('time.min', { v: num(n) }); }
  const n = Math.round(a / 3600000); return long ? t('time.hours', { n }) : t('time.h', { v: num(n) });
}

export function ago(v) {
  const d = date(v); if (!d) return '';
  const sec = Math.max(0, (now() - d) / 1000);
  if (sec < 50) return t('ago.now');
  if (sec < 3600) return t('ago.min', { n: Math.max(1, Math.round(sec / 60)) });
  if (sec < 86400) return t('ago.h', { n: Math.round(sec / 3600) });
  const days = Math.round(sec / 86400);
  return days === 1 ? t('ago.yesterday') : days < 30 ? t('ago.days', { n: days }) : day(v);
}

const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
// "Today", "Yesterday", "Nov 19", "Nov 19, 2025"
export function day(v) {
  const d = date(v); if (!d) return '';
  const n = now();
  if (sameDay(d, n)) return t('day.today');
  const y = new Date(n); y.setDate(y.getDate() - 1);
  if (sameDay(d, y)) return t('day.yesterday');
  return monthDay(d, d.getFullYear() !== n.getFullYear());
}
// isToday / isYesterday: for sentences that say "today" or "on Nov 19" differently.
export function dayKind(v) {
  const d = date(v); if (!d) return '';
  const n = now(); if (sameDay(d, n)) return 'today';
  const y = new Date(n); y.setDate(y.getDate() - 1);
  return sameDay(d, y) ? 'yesterday' : 'date';
}
export function clock(v, tenths = false) {
  const d = date(v); if (!d) return '';
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${tenths ? t('time.decimal') + Math.floor(d.getMilliseconds() / 100) : ''}`;
}
export const dayTime = v => { const d = date(v); return d ? t('time.dayTime', { day: day(v), time: clock(v) }) : ''; };
// "0:50", "12:07", "1:02:33": a running count.
export function count(ms) {
  const t0 = Math.max(0, Math.floor(ms / 1000)), hh = Math.floor(t0 / 3600), mm = Math.floor(t0 % 3600 / 60), ss = t0 % 60;
  return hh ? `${hh}:${pad(mm)}:${pad(ss)}` : `${mm}:${pad(ss)}`;
}
export const cap = t0 => t0 ? t0[0].toUpperCase() + t0.slice(1) : t0;
// The last part of a Windows or Unix path.
export const baseName = p => String(p || '').split(/[\\/]/).filter(Boolean).pop() || '';
