// Shared controls: the rotary protection knob, switches, buttons that show
// they're working, toasts, a dialog.
import { h, $, clamp, fill } from './dom.js';
import { icon3, setIcon, line, tile, COLORS } from './icons.js';
import { t, language } from './i18n.js';

// What an action said, in the app's language: ABA's own words (the CLI's,
// in English) when the app speaks English; else the page's words, and on a
// failure the CLI's reason after them, marked as English.
export function words(r, okWords, badWords) {
  if (language() === 'en' || !r.message) return r.message || (r.ok ? okWords : badWords);
  return r.ok ? okWords : [badWords, ' ', h('span.en', { lang: 'en' }, '(' + r.message + ')')];
}

// Entrance: el slides in `kind` (up | left | right | pop) after `delay` seconds
// when its screen is entered.
export function enter(el, kind, delay = 0) { el.dataset.a = kind; el.style.setProperty('--d', delay + 's'); return el; }

/* ---------------- toasts ---------------- */
export function toast(text, kind = 'ok') {
  const box = $('#toasts'); if (!box || !text || (Array.isArray(text) && !text.length)) return;
  const t = h('div.toast', { class: kind, role: kind === 'bad' ? 'alert' : 'status' }, line(kind === 'bad' ? 'warn' : kind === 'info' ? 'snow' : 'check'), h('span', text));
  box.append(t);
  while (box.children.length > 3) box.firstChild.remove();
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 400); }, kind === 'bad' ? 9000 : 4500);
}

/* ---------------- a button that does something slow ---------------- */
// Runs fn on click; while it runs the button is disabled and shows a spinner.
export function action(btn, fn) {
  btn.addEventListener('click', async () => {
    if (btn.disabled) return;
    // (a disabled button loses the focus: it gets it back after, unless the focus went somewhere else)
    const had = document.activeElement === btn;
    btn.disabled = true; btn.classList.add('busy');
    try { await fn(btn); } finally {
      btn.classList.remove('busy');
      if (btn.isConnected) { btn.disabled = false; if (had && (!document.activeElement || document.activeElement === document.body)) btn.focus({ preventScroll: true }); }
    }
  });
  return btn;
}
export const spinner = () => h('span.spin', { 'aria-hidden': 'true' });
export function button(label, { icon, cls = '', sub, onClick, title } = {}) {
  const b = h('button.btn', { type: 'button', class: cls, title }, icon ? line(icon) : null, sub ? h('span', label, h('small', sub)) : h('span', label), spinner());
  if (onClick) action(b, onClick);
  return b;
}

/* ---------------- switch ---------------- */
export function toggle(on, label, onChange) {
  const b = h('button.tog', { type: 'button', role: 'switch', 'aria-checked': on ? 'true' : 'false', 'aria-label': label, class: on ? 'on' : '' }, h('i'));
  const set = v => { b.classList.toggle('on', v); b.setAttribute('aria-checked', v ? 'true' : 'false'); };
  if (onChange) action(b, async () => {
    const want = b.getAttribute('aria-checked') !== 'true';
    set(want); // move at once, put it back if ABA says no
    if (!(await onChange(want))) set(!want);
  }); else b.disabled = true;
  b.set = set;
  return b;
}

/* ---------------- the protection knob ---------------- */
// A machined rotary control with three detents. The shield under its glass
// dome grows from a faint outline (alert only) to an armoured, bright one
// (strict), and the lit arc and ticks follow the pointer.
const DETENTS = [['alert', -120, 'preset.alert'], ['balanced', 0, 'preset.balanced'], ['strict', 120, 'preset.strict']];
export function knob({ onChange, big = false, live = true } = {}) {
  const shield = icon3('shield', COLORS.green, { live, level: 1 });
  const dets = DETENTS.map(([id, a]) => h('i.d-det', { vars: { '--a': a + 'deg' }, data: { id } }));
  const dial = h('div.dial', { class: big ? 'big' : '', role: 'slider', tabindex: '0', 'aria-label': t('knob.label'), 'aria-valuemin': '0', 'aria-valuemax': '2' },
    h('div.d-ticks'), h('div.d-ticks.lit'), h('div.d-chan'), h('div.d-arc'), ...dets,
    h('div.d-knob', h('div.d-knurl'), h('div.d-cap'), h('div.d-ptr', h('u')), h('div.d-dome', shield)),
    h('span.d-lab.l', t('preset.alert')), h('span.d-lab.r', t('preset.strict')));
  let cur = -1, busy = false;
  function show(i, custom = false) {
    cur = i; const k = custom ? 1 : i;
    dial.style.setProperty('--ang', DETENTS[k][1] + 'deg');
    dial.dataset.level = custom ? 'custom' : DETENTS[i][0];
    dets.forEach((d, j) => d.classList.toggle('on', !custom && j <= i));
    dial.setAttribute('aria-valuenow', String(k)); dial.setAttribute('aria-valuetext', custom ? t('preset.custom') : t(DETENTS[i][2]));
    setIcon(shield, { level: custom ? 1 : i, color: custom ? COLORS.amber : i === 2 ? '#b9ffd6' : COLORS.green });
  }
  async function pick(i) {
    i = clamp(i, 0, 2);
    if (busy || (i === cur && dial.dataset.level !== 'custom')) { show(Math.max(0, cur), dial.dataset.level === 'custom'); return; }
    const prev = cur, wasCustom = dial.dataset.level === 'custom';
    show(i); busy = true; dial.classList.add('busy');
    let ok = true; try { ok = onChange ? await onChange(DETENTS[i][0]) : true; } catch { ok = false; }
    busy = false; dial.classList.remove('busy');
    if (!ok) show(Math.max(0, prev), wasCustom);
  }
  dial.addEventListener('keydown', e => {
    const d = { ArrowLeft: -1, ArrowDown: -1, ArrowRight: 1, ArrowUp: 1 }[e.key];
    if (d) { e.preventDefault(); pick((dial.dataset.level === 'custom' ? 1 : cur) + d); }
    else if (e.key === 'Home') { e.preventDefault(); pick(0); } else if (e.key === 'End') { e.preventDefault(); pick(2); }
  });
  // Turn it with the pointer: it follows, then settles in the nearest detent.
  const angleAt = e => { const r = dial.getBoundingClientRect(); const a = Math.atan2(e.clientX - (r.left + r.width / 2), -(e.clientY - (r.top + r.height / 2))) * 180 / Math.PI; return clamp(a, -120, 120); };
  let drag = false;
  dial.addEventListener('pointerdown', e => { if (busy || e.button) return; drag = true; dial.setPointerCapture(e.pointerId); dial.classList.add('drag'); dial.style.setProperty('--ang', angleAt(e) + 'deg'); });
  dial.addEventListener('pointermove', e => { if (drag) dial.style.setProperty('--ang', angleAt(e) + 'deg'); });
  const drop = e => { if (!drag) return; drag = false; dial.classList.remove('drag'); const a = angleAt(e); pick(a < -60 ? 0 : a > 60 ? 2 : 1); };
  dial.addEventListener('pointerup', drop); dial.addEventListener('pointercancel', () => { if (drag) { drag = false; dial.classList.remove('drag'); show(Math.max(0, cur), dial.dataset.level === 'custom'); } });
  return {
    el: dial,
    set(id) { const i = DETENTS.findIndex(d => d[0] === id); if (!busy && !drag) show(i < 0 ? 1 : i, i < 0); },
    pick: id => pick(DETENTS.findIndex(d => d[0] === id)),
  };
}

/* ---------------- dialog ---------------- */
export function dialog(title, body, { wide = false, cls = '', onClose } = {}) {
  const host = $('#overlay'); const prev = document.activeElement;
  const close = () => { if (!wrap.isConnected) return; wrap.remove(); document.removeEventListener('keydown', onKey, true); if (onClose) onClose(); if (prev && prev.isConnected) prev.focus(); };
  const x = h('button.dlg-x', { type: 'button', 'aria-label': t('ui.closeThis'), on: { click: close } }, line('x')); // (not "Close": that's the window's)
  const box = h('div.dlg.panel', { class: (wide ? 'wide ' : '') + cls, role: 'dialog', 'aria-modal': 'true', 'aria-label': title }, h('div.dlg-h', h('h2', title), x), h('div.dlg-b', body));
  const wrap = h('div.dlg-wrap', { on: { mousedown: e => { if (e.target === wrap) close(); } } }, box);
  const onKey = e => {
    if (e.key === 'Escape') { e.stopPropagation(); close(); return; }
    if (e.key !== 'Tab') return; // keep the focus inside
    const f = [...box.querySelectorAll('button:not([disabled]),input:not([disabled]),[tabindex="0"]')].filter(e => e.offsetParent); if (!f.length) return;
    const i = f.indexOf(document.activeElement);
    if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); } else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
  };
  document.addEventListener('keydown', onKey, true);
  host.append(wrap); x.focus();
  return { close, box };
}

// "Copy": the page may not touch the clipboard; Go does it.
export function copyButton(bridge, getText, label = t('ui.copy'), cls = 'sm') {
  const b = button(label, { icon: 'copy', cls });
  action(b, async () => {
    const ok = await bridge.copy(getText());
    const s = b.querySelector('span'); const was = s.textContent;
    s.textContent = ok ? t('ui.copied') : t('ui.copyFailed'); b.classList.toggle('done', ok);
    setTimeout(() => { s.textContent = was; b.classList.remove('done'); }, 1600);
  });
  return b;
}

/* ---------------- asking first ---------------- */
// A question with two answers. Resolves true when the answer was yes; the
// yes button runs `doIt` (if given) and shows it working, and the dialog
// stays open with the message when it fails.
export function confirmDialog(title, text, { yes = t('ui.yes'), no = t('ui.cancel'), danger = false, icon = '', color = COLORS.amber, extra = null, doIt = null } = {}) {
  return new Promise(resolve => {
    let done = false;
    const err = h('p.dlg-err', { role: 'alert', hidden: true });
    const yb = button(yes, { cls: danger ? 'kill sm' : 'primary sm' }), nb = button(no, { cls: 'sm' });
    const d = dialog(title, [h('div.cf', icon ? tile(icon, color, 't-lg', { live: true }) : null, h('div.cf-t', (Array.isArray(text) ? text : [text]).map(t => h('p', t)), extra)), err, h('div.cf-btns', nb, yb)],
      { cls: danger ? 'danger' : '', onClose: () => { if (!done) resolve(false); } });
    nb.addEventListener('click', () => d.close());
    action(yb, async () => {
      if (!doIt) { done = true; resolve(true); d.close(); return; }
      err.hidden = true; nb.disabled = true;
      let r; try { r = await doIt(); } catch (e) { r = { ok: false, message: String(e && e.message || e) }; }
      nb.disabled = false;
      if (r && r.ok === false) { fill(err, words(r, '', t('ui.didntWork'))); err.hidden = false; return; }
      done = true; resolve(r || true); d.close();
    });
    yb.focus();
  });
}

/* ---------------- typing things in ---------------- */
// A labelled input. Secrets (secret: true) are password fields: what's typed
// is never shown, never put back, and cleared as soon as it has been sent.
let fieldN = 0;
export function field(label, { value = '', placeholder = '', hint = '', secret = false, mono = false, max = 400, kind = 'text', check = null, onEnter = null, cls = '' } = {}) {
  const id = 'f' + (++fieldN);
  const input = h('input', { id, type: secret ? 'password' : 'text', placeholder, autocomplete: secret ? 'new-password' : 'off', spellcheck: 'false', maxlength: String(max), inputmode: kind === 'number' ? 'numeric' : kind === 'email' ? 'email' : null, class: mono ? 'mono' : '' });
  input.value = value;
  const msg = h('span.fl-msg', { 'aria-live': 'polite' });
  const wrap = h('label.fl', { for: id, class: cls }, h('span.fl-l', label), h('span.fl-in', input), hint ? h('span.fl-hint', hint) : null, msg);
  let dirty = false;
  input.addEventListener('input', () => { dirty = true; wrap.classList.remove('bad'); msg.textContent = ''; });
  if (onEnter) input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); onEnter(); } });
  const f = {
    el: wrap, input,
    get value() { return input.value.trim(); },
    set value(v) { input.value = v; dirty = false; },
    get dirty() { return dirty; },
    // Show the stored value only while the person hasn't typed over it.
    sync(v) { if (!dirty && document.activeElement !== input) input.value = v || ''; },
    clear() { input.value = ''; dirty = false; },
    error(w) { const bad = Array.isArray(w) ? w.length > 0 : !!w; wrap.classList.toggle('bad', bad); fill(msg, w || ''); if (bad) input.focus(); return !bad; },
    // The page's own check (for a quick answer); ABA checks again.
    ok() { const t = check ? check(f.value) : ''; return f.error(t); },
  };
  return f;
}

// A row of choices, one picked (role radiogroup; arrow keys move).
export function segmented(label, options, value, onPick, { cls = '' } = {}) {
  const btns = options.map(o => h('button', { type: 'button', role: 'radio', data: { v: o.id }, title: o.title || null }, o.icon ? tile(o.icon, o.color || COLORS.green, 't-sm') : null, h('span', o.label)));
  const el = h('div.seg', { role: 'radiogroup', 'aria-label': label, class: cls }, btns);
  let cur = null;
  const set = v => { cur = v; for (const b of btns) { const on = b.dataset.v === v; b.classList.toggle('on', on); b.setAttribute('aria-checked', on ? 'true' : 'false'); b.tabIndex = on || (!options.some(o => o.id === v) && b === btns[0]) ? 0 : -1; } };
  btns.forEach((b, i) => {
    b.addEventListener('click', () => { if (b.disabled) return; set(b.dataset.v); if (onPick) onPick(b.dataset.v); });
    b.addEventListener('keydown', e => {
      const d = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[e.key]; if (!d) return;
      e.preventDefault(); const n = btns[(i + d + btns.length) % btns.length]; n.focus(); n.click();
    });
  });
  set(value);
  return { el, set, get value() { return cur; }, buttons: btns };
}

// A tick box (role checkbox), for lists of things to pick.
export function tick(on, label, onChange) {
  const b = h('button.tick', { type: 'button', role: 'checkbox', 'aria-checked': on ? 'true' : 'false', 'aria-label': label, class: on ? 'on' : '' }, line('check'));
  b.addEventListener('click', () => { const v = b.getAttribute('aria-checked') !== 'true'; b.setAttribute('aria-checked', String(v)); b.classList.toggle('on', v); if (onChange) onChange(v); });
  b.set = v => { b.setAttribute('aria-checked', String(v)); b.classList.toggle('on', v); };
  return b;
}

// What an action said: a toast, and true when it worked.
export function said(r, okWords, badWords) {
  toast(words(r, okWords, badWords), r.ok ? 'ok' : 'bad');
  return r.ok;
}
