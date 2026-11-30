// Sentences about ABA's data, in the app's language. The data comes from Go
// in English (internal/appapi); where it has what a sentence is made of (a
// category, an outcome, an ID), the sentence is the catalog's; where it
// only has English words, goT() looks them up ("go:" keys) and leaves them
// as they are otherwise.
import { t, goT, has } from './i18n.js';

// An alert row's one short sentence (AlertRow.line, written here).
export function rowLine(r) {
  if (r.test) return t('row.test');
  if (r.category === 'miner') return t('row.miner');
  if (r.category === 'clipper') return t('row.clipper');
  if (r.outcome === 'noted') return t('row.noted');
  if (r.outcome === 'trusted') return r.bait ? t('row.trustedBait', { bait: goT(r.bait) }) : t('row.trusted');
  if (r.category === 'stealer') {
    const verb = r.access === 'delete' ? 'deleted' : r.access === 'write' ? 'changed' : 'opened';
    const s = r.bait ? t('row.' + verb, { bait: goT(r.bait) }) : t('row.' + verb + 'Any');
    return r.tier === 'critical' ? t('row.stealer', { what: s }) : s;
  }
  return goT(r.line);
}

// A protection level's name and what it does on a catch (Snapshot.preset).
export const presetName = p => has('preset.' + p.id) ? t('preset.' + p.id) : goT(p.name);
export const presetSays = p => has('presetSays.' + p.id) ? t('presetSays.' + p.id) : goT(p.says);
// …and in Settings, the three levels' cards (Settings.presets[].says).
export const presetCard = p => has('presetCard.' + p.id) ? t('presetCard.' + p.id) : goT(p.says);

// A NetShield list's names and words, by its ID (Go's English otherwise).
export const listLabel = l => has('ns.list.' + l.id) ? t('ns.list.' + l.id) : goT(l.label);
export const listShort = (id, label) => has('ns.short.' + id) ? t('ns.short.' + id) : goT(label);
export const listSays = l => has('ns.says.' + l.id) ? t('ns.says.' + l.id) : goT(l.says);
export const listCaveat = l => l.caveat ? (has('ns.caveat.' + l.id) ? t('ns.caveat.' + l.id) : goT(l.caveat)) : '';
export const listWarn = l => l.warn ? (has('ns.warn.' + l.id) ? t('ns.warn.' + l.id) : goT(l.warn)) : '';

// A list of things the language's way ("a, b and c").
export function list(items) {
  const l = document.documentElement.lang || 'en';
  try { return new Intl.ListFormat(l === 'en' ? 'en-GB' : l, { style: 'long', type: 'conjunction' }).format(items); }
  catch { return items.join(', '); }
}
// A list's kind inside a sentence ("412 ads", "blocks malware, ads"): its own word, never a
// lower-cased label (German nouns keep their capital).
export const listKind = (id, label) => has('ns.kind.' + id) ? t('ns.kind.' + id) : goT(label).toLowerCase();

// A catch in a few words (Snapshot.touches.catches[].label: "Hidden miner frozen", "setup.exe killed").
export function catchLabel(label) {
  const m = /^(Stealer|Hidden miner|Clipper|Program|.+?) (frozen|killed|cut off|stopped|let go|caught)$/.exec(label || '');
  if (!m) return goT(label);
  const what = { Stealer: 'stealer', 'Hidden miner': 'miner', Clipper: 'clipper', Program: 'program' }[m[1]];
  return t('catch.' + m[2].replace(' ', ''), { what: what ? t('catch.' + what) : m[1] });
}
