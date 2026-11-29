/*
 * Selection Race — a private target race for 2 to 4 people, with no backend.
 *
 * Storage:  everything lives in this browser's localStorage (persistent storage
 *           is requested so the browser doesn't evict it). Nothing is written
 *           to the repository or to any server we run.
 * Offline:  sw.js caches the app shell; the app opens and works without internet.
 * Sync:     racers who are online at the same time connect directly to each
 *           other over WebRTC (DTLS-encrypted), as a small mesh. PeerJS's public
 *           broker only introduces them and only ever sees a hash. Each side
 *           proves it knows the race key with an HMAC challenge — the key
 *           itself never travels.
 * Relay:    changes are also posted, end-to-end encrypted with the race key, to a
 *           public ntfy.sh topic whose name is a hash of the key. Racers who were
 *           offline pick them up later (ntfy keeps messages ~12 hours), and it
 *           works on networks where direct WebRTC links are blocked.
 * Fallback: copy/paste sync code and backup file, both merge safely.
 */
'use strict';
(() => {
  const STORE = 'selrace:v1';
  const MAX_RACERS = 4;
  const APP_VERSION = 5;
  const LIMITS = { title: 140, name: 24, targets: 1500, done: 4000, players: 16, msg: 2_000_000, photo: 60_000 };
  const SUBJECTS = [
    { id: 'phy', label: 'Physics', color: '#2F8F83' },
    { id: 'chem', label: 'Chemistry', color: '#C9A227' },
    { id: 'bot', label: 'Botany', color: '#5E9E3A' },
    { id: 'zoo', label: 'Zoology', color: '#B4235A' },
    { id: 'test', label: 'Mock test', color: '#3A3833' },
    { id: 'rev', label: 'Revision', color: '#8F8778' },
    { id: 'other', label: 'Other', color: '#A39E92' },
  ];
  const SUBJ = Object.fromEntries(SUBJECTS.map(s => [s.id, s]));
  const ROAD_TOP = 180, ROAD_GAP = 164, WINDOW_PAD = 1000;

  /* ---------------- DOM helpers (user text only via textContent) ---------------- */
  const $ = (s, r = document) => r.querySelector(s);
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'style') { for (const [sk, sv] of Object.entries(v)) sk.startsWith('--') ? n.style.setProperty(sk, sv) : (n.style[sk] = sv); }
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return n;
  }
  const SVGNS = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs, ...kids) {
    const n = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    kids.forEach(k => n.append(k));
    return n;
  }
  // Static icon paths (trusted constants, never user data)
  const ICONS = {
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    plus: ['M12 5v14', 'M5 12h14'],
    close: ['M6 6l12 12', 'M18 6L6 18'],
    flag: ['M6 21V4', 'M6 4h10.5l-2 4 2 4H6'],
    trophy: ['M8 21h8', 'M12 17v4', 'M7 4h10v5a5 5 0 0 1-10 0z', 'M17 6h3a3 3 0 0 1-3 4', 'M7 6H4a3 3 0 0 0 3 4'],
    copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
    share: ['M12 3v13', 'M7 8l5-5 5 5', 'M5 13v7h14v-7'],
    link: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    camera: ['M4 8h3l2-3h6l2 3h3v11H4z', 'M12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z'],
    sun: ['M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
    moon: ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
    up: ['M12 19V5', 'M5 12l7-7 7 7'],
    back: ['M9 14l-4-4 4-4', 'M5 10h9a5 5 0 0 1 0 10h-2'],
    download: ['M12 4v12', 'M7 11l5 5 5-5', 'M5 20h14'],
  };
  const icon = name => svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' }, ...ICONS[name].map(d => svg('path', { d })));

  /* ---------------- Random / crypto ---------------- */
  const ALPHA = 'abcdefghijkmnpqrstuvwxyz23456789'; // 32 chars → unbiased from bytes
  function randId(n = 10) {
    const b = crypto.getRandomValues(new Uint8Array(n));
    return Array.from(b, x => ALPHA[x % 32]).join('');
  }
  const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  async function sha256hex(text) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))); }
  async function hmacHex(key, msg) {
    const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg)));
  }
  function safeEq(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let r = 0;
    for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return r === 0;
  }
  function b64urlEncode(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function b64urlDecode(s) {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
    return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
  }

  /* ---------------- State, validation, merge ---------------- */
  const isId = v => typeof v === 'string' && /^[a-z0-9]{6,32}$/.test(v);
  const isPid = v => typeof v === 'string' && /^[a-z0-9]{1,16}$/.test(v); // 'a'/'b' kept from v1 races
  const isKey = v => typeof v === 'string' && /^[a-z0-9]{16,64}$/.test(v);
  const isPhoto = v => typeof v === 'string' && v.length <= LIMITS.photo && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(v);
  const CTRL = new RegExp('[\\x00-\\x1f\\x7f' + String.fromCharCode(0x2028, 0x2029) + ']', 'g');
  const str = (v, max) => typeof v === 'string' ? v.replace(CTRL, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '';
  const num = v => (typeof v === 'number' && Number.isFinite(v) && v > 0 && v < 4e12) ? Math.floor(v) : 0;
  const emptyDoc = () => ({ targets: {}, players: {}, done: {} });

  function sanitizePlayer(p) {
    if (!p || typeof p !== 'object') return null;
    if (p.left === true) return { name: '', left: true, u: num(p.u), joined: num(p.joined) }; // name & photo removed
    const name = str(p.name, LIMITS.name);
    if (!name) return null;
    const out = { name, u: num(p.u), joined: num(p.joined) };
    if (isPhoto(p.photo)) out.photo = p.photo;
    return out;
  }
  function sanitizeDoc(d) {
    if (!d || typeof d !== 'object') return null;
    const out = emptyDoc();
    let n = 0;
    if (d.targets && typeof d.targets === 'object') {
      for (const [id, t] of Object.entries(d.targets)) {
        if (n >= LIMITS.targets) break;
        if (!isId(id) || !t || typeof t !== 'object') continue;
        const deleted = t.deleted === true;
        const title = deleted ? '' : str(t.title, LIMITS.title);
        if (!deleted && !title) continue;
        out.targets[id] = { id, title, subject: SUBJ[t.subject] ? t.subject : 'other', order: num(t.order), by: isPid(t.by) ? t.by : '', u: num(t.u), deleted };
        n++;
      }
    }
    if (d.players && typeof d.players === 'object') {
      let k = 0;
      for (const [pid, p] of Object.entries(d.players)) {
        if (k >= LIMITS.players) break;
        if (!isPid(pid)) continue;
        const sp = sanitizePlayer(p);
        if (sp) { out.players[pid] = sp; k++; }
      }
    }
    if (d.done && typeof d.done === 'object') {
      let k = 0;
      for (const [pid, m] of Object.entries(d.done)) {
        if (k++ >= LIMITS.players || !isPid(pid) || !m || typeof m !== 'object') continue;
        const row = {};
        let j = 0;
        for (const [tid, e] of Object.entries(m)) {
          if (j++ >= LIMITS.done) break;
          if (!isId(tid) || !e || typeof e !== 'object') continue;
          row[tid] = { on: e.on === true, at: num(e.at), u: num(e.u) };
        }
        out.done[pid] = row;
      }
    }
    return out;
  }

  // Last-writer-wins per target / per player / per tick. Returns list of events.
  function mergeDoc(base, inc) {
    const events = [];
    let count = Object.keys(base.targets).length;
    for (const [id, t] of Object.entries(inc.targets)) {
      const cur = base.targets[id];
      if (!cur) { if (count >= LIMITS.targets) continue; count++; base.targets[id] = t; events.push({ type: 'target' }); }
      else if (t.u > cur.u) { base.targets[id] = t; events.push({ type: 'target' }); }
    }
    for (const [pid, p] of Object.entries(inc.players)) {
      const cur = base.players[pid];
      if (!cur && Object.keys(base.players).length >= LIMITS.players) continue;
      if (!cur || p.u > cur.u) {
        base.players[pid] = p;
        events.push({ type: 'player', pid, joined: !cur && !p.left, left: p.left && (!cur || !cur.left) });
      }
    }
    for (const [pid, row] of Object.entries(inc.done)) {
      if (!base.players[pid]) continue;
      const mine = base.done[pid] || (base.done[pid] = {});
      for (const [tid, e] of Object.entries(row)) {
        const cur = mine[tid];
        if (!cur || e.u > cur.u) {
          mine[tid] = e;
          events.push({ type: 'done', pid, tid, on: e.on, fresh: e.on && (!cur || !cur.on) });
        }
      }
    }
    return events;
  }

  const emptyDirty = () => ({ t: {}, d: {}, p: false });
  function defaults() { return { me: null, room: null, doc: emptyDoc(), prefs: { freeOrder: false, theme: 'system' }, seen: {}, host: false, hint: '', leaving: false, claim: false, dirty: emptyDirty(), relay: { t: 0, snap: 0 } }; }
  function loadDirty(x) {
    const out = emptyDirty();
    if (!x || typeof x !== 'object') return out;
    for (const k of ['t', 'd']) if (x[k] && typeof x[k] === 'object') for (const id of Object.keys(x[k]).slice(0, LIMITS.targets)) if (isId(id)) out[k][id] = 1;
    out.p = x.p === true;
    return out;
  }
  // Safety nets so a race is never lost: a mirror copy of the current race, and a
  // vault of earlier races that were replaced or couldn't be read.
  const BACKUP = 'selrace:backup', VAULT = 'selrace:vault', LEFT = 'selrace:left';
  function readJSON(k) { try { const r = localStorage.getItem(k); return r ? JSON.parse(r) : null; } catch (e) { return null; } }
  function parseState(p) {
    if (!p || typeof p !== 'object') return null;
    const pid = p.me && (p.me.pid || p.me.slot);
    const me = p.me && isPid(pid) && str(p.me.name, LIMITS.name) ? { pid, name: str(p.me.name, LIMITS.name) } : null;
    const room = p.room && isId(p.room.id) && isKey(p.room.key) ? { id: p.room.id, key: p.room.key } : null;
    const prefs = p.prefs || {};
    const seen = {};
    if (p.seen && typeof p.seen === 'object') for (const [k, v] of Object.entries(p.seen)) if (isPid(k) && num(v)) seen[k] = num(v);
    return {
      me, room, doc: sanitizeDoc(p.doc) || emptyDoc(), seen,
      prefs: { freeOrder: !!prefs.freeOrder, theme: ['light', 'dark'].includes(prefs.theme) ? prefs.theme : 'system' },
      host: p.host === true || (p.me && p.me.slot === 'a'),
      hint: isPid(p.hint) ? p.hint : (p.me && p.me.slot === 'b' ? 'a' : ''),
      leaving: p.leaving === true,
      claim: p.claim === true,
      dirty: loadDirty(p.dirty),
      relay: { t: num(p.relay && p.relay.t), snap: num(p.relay && p.relay.snap) },
    };
  }
  const hasRace = st => !!(st && st.me && st.room);
  const raceSize = st => Object.values(st.doc.targets).filter(t => !t.deleted).length;
  function stash(raw, why) {
    try {
      const st = parseState(typeof raw === 'string' ? JSON.parse(raw) : raw);
      if (!hasRace(st)) return;
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw);
      const vault = (readJSON(VAULT) || []).filter(v => v && v.room !== st.room.id);
      vault.push({ at: Date.now(), why, room: st.room.id, raw: text });
      while (vault.length > 5) vault.shift();
      localStorage.setItem(VAULT, JSON.stringify(vault));
    } catch (e) { /* storage full — nothing else to do */ }
  }
  function vaultList() {
    return (readJSON(VAULT) || []).map((v, i) => {
      try { const st = parseState(JSON.parse(v.raw)); return hasRace(st) ? { i, at: v.at, st } : null; } catch (e) { return null; }
    }).filter(Boolean).reverse();
  }
  let restoredFromBackup = false;
  function load() {
    let main = null;
    try { main = parseState(JSON.parse(localStorage.getItem(STORE) || 'null')); }
    catch (e) { stash(localStorage.getItem(STORE), 'unreadable'); }
    if (hasRace(main)) {
      // If something replaced the race without keeping it (e.g. an old cached copy of the app
      // started a new race), the mirror still holds the earlier one: keep it restorable.
      const mirrorRaw = (() => { try { return localStorage.getItem(BACKUP); } catch (e) { return null; } })();
      const mirror = mirrorRaw ? parseState(readJSON(BACKUP)) : null;
      if (hasRace(mirror) && mirror.room.id !== main.room.id && raceSize(mirror)) stash(mirrorRaw, 'replaced');
      return main;
    }
    // The main copy is missing or has no race: bring the race back from the mirror,
    // unless the user deliberately left it on this phone.
    let left = false;
    try { left = !!localStorage.getItem(LEFT); } catch (e) {}
    const mirror = left ? null : parseState(readJSON(BACKUP));
    if (hasRace(mirror)) { restoredFromBackup = true; if (main) mirror.prefs = main.prefs; return mirror; }
    return main ? { ...defaults(), prefs: main.prefs } : defaults();
  }
  let S = load();
  function save() {
    try {
      const text = JSON.stringify(S);
      localStorage.setItem(STORE, text);
      if (hasRace(S)) localStorage.setItem(BACKUP, text);
    } catch (e) { toast('Could not save on this device — storage is full or blocked'); }
  }
  if (restoredFromBackup) save();
  let clock = 0;
  const stamp = () => (clock = Math.max(Date.now(), clock + 1));

  // Ask the browser to keep our data even when the device is low on space.
  function requestPersistence() {
    try { if (navigator.storage && navigator.storage.persist) navigator.storage.persisted().then(p => p || navigator.storage.persist()).catch(() => {}); } catch (e) {}
  }

  /* ---------------- Derived ---------------- */
  let listCache = null, activeCache = null;
  const invalidate = () => { listCache = null; activeCache = null; colorCache = null; };
  const list = () => listCache || (listCache = Object.values(S.doc.targets).filter(t => !t.deleted).sort((x, y) => x.order - y.order || (x.id < y.id ? -1 : 1)));
  // Active racers in join order (that order decides their colour)
  const active = () => activeCache || (activeCache = Object.entries(S.doc.players).filter(([, p]) => !p.left)
    .sort(([a, x], [b, y]) => (x.joined || 0) - (y.joined || 0) || (a < b ? -1 : 1)).map(([pid]) => pid));
  const others = () => active().filter(p => p !== S.me.pid);
  // Colours stay put when someone leaves: each racer keeps the slot of their join order if it's free.
  let colorCache = null;
  function colorMap() {
    if (colorCache) return colorCache;
    const all = Object.entries(S.doc.players).sort(([a, x], [b, y]) => (x.joined || 0) - (y.joined || 0) || (a < b ? -1 : 1)).map(([pid]) => pid);
    const used = new Set(), map = {};
    for (const pid of active()) {
      let c = all.indexOf(pid) % 4;
      if (used.has(c)) c = [0, 1, 2, 3].find(x => !used.has(x)) ?? 0;
      used.add(c); map[pid] = c;
    }
    return (colorCache = map);
  }
  const colorIdx = pid => colorMap()[pid] ?? 0;
  const role = pid => 'p' + colorIdx(pid);
  const doneRow = pid => S.doc.done[pid] || {};
  const isDone = (pid, id) => !!(doneRow(pid)[id] && doneRow(pid)[id].on);
  const curIndex = (pid, L) => { const i = L.findIndex(t => !isDone(pid, t.id)); return i < 0 ? L.length : i; };
  const doneCount = (pid, L) => L.reduce((n, t) => n + (isDone(pid, t.id) ? 1 : 0), 0);
  const player = pid => S.doc.players[pid] || (S.me && S.me.pid === pid ? { name: S.me.name } : null);
  const nameOf = pid => (player(pid) && player(pid).name) || '';
  const photoOf = pid => (player(pid) && player(pid).photo) || '';
  const initial = name => (name || '?').trim().charAt(0).toUpperCase() || '?';
  function todayCount(pid) {
    const d = new Date(); d.setHours(0, 0, 0, 0);
    const t0 = d.getTime(), live = new Set(list().map(t => t.id));
    return Object.entries(doneRow(pid)).filter(([id, e]) => e.on && e.at >= t0 && live.has(id)).length;
  }
  function clears(pid) {
    const L = list(), idx = new Map(L.map((t, i) => [t.id, i]));
    return Object.entries(doneRow(pid)).filter(([id, e]) => e.on && idx.has(id))
      .map(([id, e]) => ({ t: S.doc.targets[id], i: idx.get(id), at: e.at })).sort((x, y) => y.at - x.at);
  }
  const fmtFull = ts => new Date(ts).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' });
  const fmtShort = ts => new Date(ts).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
  function ago(ts) {
    const m = Math.round((Date.now() - ts) / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60);
    if (h < 24) return `${h}h ago`;
    const d = Math.round(h / 24);
    return d < 7 ? `${d}d ago` : fmtShort(ts);
  }
  const isOnline = pid => pid !== S.me.pid && Sync.livePids().has(pid);
  function presenceText(pid) {
    if (pid === S.me.pid) return 'This is you';
    if (isOnline(pid)) return 'Online now';
    return S.seen[pid] ? `Last seen ${ago(S.seen[pid])}` : 'Offline';
  }
  const ordinal = n => n + (['th', 'st', 'nd', 'rd'][(n % 100 - 20) % 10] || ['th', 'st', 'nd', 'rd'][n % 100] || 'th');

  /* ---------------- Avatar ---------------- */
  function avatar(pid, extra = '') {
    const name = nameOf(pid), photo = photoOf(pid);
    const a = el('div', { class: `avatar ${role(pid)} ${extra}${name ? '' : ' ghost'}` });
    if (photo) a.append(el('img', { src: photo, alt: '', draggable: 'false' }));
    else a.textContent = name ? initial(name) : '?';
    return a;
  }

  /* ---------------- Theme ---------------- */
  const darkQuery = matchMedia('(prefers-color-scheme: dark)');
  const effectiveTheme = () => (S.prefs.theme === 'system' ? (darkQuery.matches ? 'dark' : 'light') : S.prefs.theme);
  function applyTheme() {
    const root = document.documentElement;
    if (S.prefs.theme === 'system') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', S.prefs.theme);
    const dark = effectiveTheme() === 'dark';
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', dark ? '#12120F' : '#F4F1EA');
    const btn = $('#themeBtn');
    if (btn) { btn.replaceChildren(icon(dark ? 'sun' : 'moon')); btn.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode'); }
  }
  function setTheme(t) { S.prefs.theme = t; save(); applyTheme(); if (S.me && list().length) renderPath({ scroll: 'none' }); }

  /* ---------------- Actions ---------------- */
  // Remember what *we* changed, so the relay can post just that.
  function touch(kind, id) { if (kind === 'p') S.dirty.p = true; else S.dirty[kind][id] = 1; }
  function commit(opts = {}) { invalidate(); save(); render(opts); Sync.broadcast(); Relay.changed(); }

  function addTargets(titles, subject) {
    const base = stamp();
    let added = 0;
    const room = LIMITS.targets - Object.keys(S.doc.targets).length;
    titles.slice(0, Math.max(0, room)).forEach((title, i) => {
      const id = randId(10);
      S.doc.targets[id] = { id, title, subject, order: base + i, by: S.me.pid, u: stamp(), deleted: false };
      touch('t', id);
      added++;
    });
    if (added < titles.length) toast(`Limit reached — added ${added}`);
    return added;
  }
  function canTick(t, L) {
    if (isDone(S.me.pid, t.id)) return false;
    return S.prefs.freeOrder || L.indexOf(t) === curIndex(S.me.pid, L);
  }
  function setDone(id, on) {
    const row = S.doc.done[S.me.pid] || (S.doc.done[S.me.pid] = {});
    row[id] = { on, at: on ? Date.now() : 0, u: stamp() };
    touch('d', id);
  }
  // Levels that "move me back here" would un-mark
  function backList(t, L) {
    const me = S.me.pid;
    if (S.prefs.freeOrder) return isDone(me, t.id) ? [t] : [];
    return L.slice(L.indexOf(t)).filter(x => isDone(me, x.id));
  }
  function moveBack(t) {
    const L = list(), undo = backList(t, L), i = L.indexOf(t);
    if (!undo.length) return;
    const go = () => { undo.forEach(x => setDone(x.id, false)); Road.lastMe = null; commit(); toast(undo.length > 1 ? `Moved back to level ${i + 1}` : `Level ${i + 1} marked not done`); };
    if (undo.length === 1) { closeSheet(); go(); return; }
    confirmSheet(`Move back to level ${i + 1}?`, `This un-marks ${undo.length} levels you cleared (level ${i + 1} onwards). Everyone will see you back here.`, 'Move me back', go);
  }
  function setProfile(name, photo) {
    S.me.name = name;
    const prev = S.doc.players[S.me.pid];
    const p = { name, u: stamp(), joined: (prev && prev.joined) || Date.now() };
    if (photo) p.photo = photo;
    S.doc.players[S.me.pid] = p;
    touch('p');
  }

  /* ---------------- Photo processing (shrinks to a small square JPEG) ---------------- */
  async function photoFromFile(file) {
    if (!file || !/^image\//.test(file.type)) throw new Error('not an image');
    if (file.size > 25 * 1024 * 1024) throw new Error('too big');
    let src;
    if (window.createImageBitmap) {
      try { src = await createImageBitmap(file); } catch (e) { src = null; }
    }
    if (!src) {
      const dataUrl = await new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsDataURL(file); });
      src = await new Promise((res, rej) => { const im = new Image(); im.onload = () => res(im); im.onerror = rej; im.src = dataUrl; });
    }
    const w = src.width, h = src.height, side = Math.min(w, h);
    const size = 160, cv = document.createElement('canvas');
    cv.width = size; cv.height = size;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, size, size);
    ctx.drawImage(src, (w - side) / 2, (h - side) / 2, side, side, 0, 0, size, size);
    for (const q of [0.82, 0.7, 0.55]) {
      const url = cv.toDataURL('image/jpeg', q);
      if (isPhoto(url)) return url;
    }
    throw new Error('could not compress');
  }
  // Reusable photo + name editor
  function profileEditor(initName, initPhoto) {
    let photo = initPhoto || '';
    const nameIn = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.name), placeholder: 'Your first name', autocomplete: 'given-name', enterkeyhint: 'done' });
    nameIn.value = initName || '';
    const fileIn = el('input', { type: 'file', accept: 'image/*', hidden: true });
    const pick = el('button', { class: 'photo-pick', type: 'button', 'aria-label': 'Choose profile photo', onclick: () => fileIn.click() });
    const removeBtn = el('button', { class: 'linkish', type: 'button', text: 'Remove photo', onclick: () => { photo = ''; paint(); } });
    function paint() {
      pick.replaceChildren();
      pick.classList.toggle('has', !!photo);
      pick.append(photo ? el('img', { src: photo, alt: '' }) : icon('camera'), el('span', { class: 'cam' }, icon(photo ? 'camera' : 'plus')));
      removeBtn.hidden = !photo;
    }
    fileIn.addEventListener('change', async () => {
      const f = fileIn.files && fileIn.files[0];
      fileIn.value = '';
      if (!f) return;
      try { photo = await photoFromFile(f); paint(); } catch (e) { toast('Could not use that photo — try another'); }
    });
    paint();
    const node = el('div', { class: 'profile-edit' }, pick, fileIn,
      el('div', { class: 'grow' }, el('span', { class: 'hint', text: 'YOUR NAME' }), nameIn, removeBtn));
    return { node, nameIn, get photo() { return photo; } };
  }

  /* ---------------- Rendering ---------------- */
  function render(opts = {}) {
    applyTheme();
    if (!S.me || !S.room) { showOnboarding(); return; }
    $('#onboard').hidden = true;
    $('#app').hidden = false;
    document.body.className = 'me-' + colorIdx(S.me.pid);
    renderScore();
    renderInvite();
    renderPath(opts);
    renderJump();
    Sync.paintStatus();
  }

  function standings(L) {
    return active().map(pid => ({ pid, n: doneCount(pid, L) })).sort((x, y) => y.n - x.n || (x.pid === S.me.pid ? -1 : 1));
  }
  function renderScore() {
    const L = list(), total = L.length, me = S.me.pid;
    const st = standings(L);
    const top = st.length ? st[0].n : 0;
    const uniqueTop = st.filter(x => x.n === top).length === 1;
    const rankOf = pid => 1 + st.filter(x => x.n > (st.find(y => y.pid === pid) || { n: 0 }).n).length;
    const order = [me, ...st.map(x => x.pid).filter(p => p !== me)];
    const card = pid => {
      const name = nameOf(pid), n = doneCount(pid, L);
      const pct = total ? Math.round((n / total) * 100) : 0;
      const lead = st.length > 1 && total && uniqueTop && n === top && n > 0;
      const tag = pid === me ? 'You' : (isOnline(pid) ? 'Online' : 'Racer');
      return el('button', { class: `score-card ${role(pid)}`, type: 'button', onclick: () => openPlayer(pid), 'aria-label': `${name} — details` },
        el('div', { class: 'score-head' },
          avatar(pid),
          el('div', { class: 'score-who' },
            el('div', { class: 'score-name', text: name }),
            el('div', { class: 'score-tag' },
              pid !== me ? el('span', { class: 'online-dot' + (isOnline(pid) ? ' on' : '') }) : null,
              tag, lead ? el('span', { class: 'crown', text: 'Leads' }) : null)),
          st.length > 2 && total ? el('span', { class: 'rank', text: ordinal(rankOf(pid)) }) : null),
        el('div', { class: 'score-num' }, el('b', { text: String(n) }), el('span', { text: `/ ${total}` })),
        el('div', { class: 'bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct) },
          el('i', { style: { width: pct + '%' } })),
        el('div', { class: 'score-foot' }, el('span', { text: `${pct}%` }), el('span', { class: 'chip-today', text: `+${todayCount(pid)} today` })));
    };
    const cards = order.map(card);
    if (active().length < MAX_RACERS && !S.leaving) {
      cards.push(el('button', { class: 'add-racer', type: 'button', onclick: inviteSheet },
        el('span', { class: 'plus' }, icon('plus')),
        el('span', { text: others().length ? 'Add a racer' : 'Invite a racer' }),
        el('small', { text: `${active().length} of ${MAX_RACERS} racers` })));
    }
    $('#scoreboard').replaceChildren(...cards);

    const line = $('#leadLine');
    line.replaceChildren();
    if (total && others().length) {
      const mine = doneCount(me, L);
      const best = st.find(x => x.pid !== me);
      if (st.every(x => x.n === top)) {
        line.append(el('span', { text: top === total ? 'Everyone finished — what a race.' : (st.length > 2 ? 'All tied. Next target decides it.' : 'Neck and neck. Next target decides it.') }));
      } else if (mine === top && uniqueTop) {
        line.append(el('span', { class: `lead-dot ${role(me)}` }), el('span', { text: `You lead by ${mine - best.n} level${mine - best.n > 1 ? 's' : ''}` }));
      } else if (mine === top) {
        const tied = st.filter(x => x.n === top && x.pid !== me).map(x => nameOf(x.pid));
        line.append(el('span', { class: `lead-dot ${role(me)}` }), el('span', { text: `Tied for the lead with ${tied.join(', ')}` }));
      } else {
        const leader = st[0].pid;
        line.append(el('span', { class: `lead-dot ${role(leader)}` }), el('span', { text: `${nameOf(leader)} leads — you’re ${top - mine} behind` }));
      }
    }
    $('#pathMeta').textContent = total ? `${total} level${total > 1 ? 's' : ''} · ${S.prefs.freeOrder ? 'free order' : 'clear in order'}` : 'Add targets to build the road';
  }

  function inviteLink() { return `${location.origin}${location.pathname}#join=${S.room.id}.${S.room.key}.${S.me.pid}`; }
  function claimRacer(pid) {
    const p = S.doc.players[pid];
    if (!p || p.left) return;
    const old = S.me.pid;
    S.doc.players[old] = { name: '', left: true, u: stamp(), joined: (S.doc.players[old] || {}).joined || 0 };
    S.me = { pid, name: p.name };
    S.claim = false; S.relay.snap = 0; S.dirty = emptyDirty();
    invalidate(); save(); Road.lastMe = null; render(); startSync();
    toast(`Welcome back, ${p.name} — your progress is restored`);
  }
  function renderInvite() {
    const slot = $('#inviteSlot');
    slot.replaceChildren();
    if (IN_APP) slot.append(el('div', { class: 'card banner' }, el('h3', { text: 'Open in your browser' }), inAppNote()));
    if (restoredFromBackup) {
      restoredFromBackup = false;
      setTimeout(() => toast('Your race was restored from this phone’s backup'), 600);
    }
    const claimable = S.claim && !S.leaving ? others().filter(p => p !== S.hint && !doneCount(S.me.pid, list())) : [];
    if (claimable.length) {
      slot.append(el('div', { class: 'card invite' },
        el('h3', { text: 'Were you already in this race?' }),
        el('p', { text: 'If your race disappeared from this phone, tap your old name to get your progress back.' }),
        el('div', { class: 'stack' }, claimable.map(pid => el('button', { class: `btn btn-soft btn-block`, type: 'button', onclick: () => confirmSheet(`Are you ${nameOf(pid)}?`, `This phone takes over ${nameOf(pid)}’s place and progress. Only do this if it’s really you.`, `Yes, I’m ${nameOf(pid)}`, () => claimRacer(pid)) }, avatar(pid), el('span', { text: `I’m ${nameOf(pid)}` })))),
        el('button', { class: 'linkish', type: 'button', onclick: () => { S.claim = false; save(); renderInvite(); } }, el('span', { text: 'No, I’m new here' }))));
    }
    if (S.leaving) {
      slot.append(el('div', { class: 'card banner' },
        el('h3', { text: 'Leaving the race…' }),
        el('p', { text: 'Your name and progress will be removed for everyone as soon as one racer is online with you. Keep the app open for a moment when they are.' }),
        el('div', { class: 'row' },
          el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => { S.leaving = false; setProfile(S.me.name, ''); commit({ scroll: 'none' }); toast('You’re back in the race'); } }, el('span', { text: 'Stay in race' })),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: eraseLocal }, el('span', { text: 'Erase from this phone now' })))));
      return;
    }
    if (Sync.full) {
      slot.append(el('div', { class: 'card banner' },
        el('h3', { text: 'This race is full' }),
        el('p', { text: `It already has ${MAX_RACERS} racers. Ask someone to leave, or start a new race.` })));
      return;
    }
    if (others().length) return;
    if (!S.host) {
      slot.append(el('div', { class: 'card invite' },
        el('h3', { text: 'Connecting to the race…' }),
        el('p', { text: `Race code ${raceCode()} — it should match the code in the inviter’s Settings. Their road appears here within a minute once they open the app (it can take until they next open it).` }),
        el('div', { class: 'row' }, el('button', { class: 'btn btn-soft', type: 'button', onclick: openSettings }, el('span', { text: 'Open manual sync' })))));
      return;
    }
    slot.append(el('div', { class: 'card invite' },
      el('h3', { text: 'Invite your racers' }),
      el('p', { text: `Send this private link to up to ${MAX_RACERS - 1} friends. When it opens on their phone, you’ll all race on the same road.` }),
      el('div', { class: 'row' },
        el('button', { class: 'btn btn-me', type: 'button', onclick: copyInvite }, icon('copy'), el('span', { text: 'Copy link' })),
        navigator.share ? el('button', { class: 'btn btn-soft', type: 'button', onclick: shareInvite }, icon('share'), el('span', { text: 'Share' })) : null)));
  }
  async function copyText(text, ok) {
    try { await navigator.clipboard.writeText(text); toast(ok); }
    catch (e) { window.prompt('Copy this:', text); }
  }
  const copyInvite = () => copyText(inviteLink(), 'Invite link copied');
  function shareInvite() { navigator.share({ title: 'Selection Race', text: `Race me to selection — ${S.me.name}`, url: inviteLink() }).catch(() => {}); }
  function inviteSheet() {
    if (active().length >= MAX_RACERS) { toast(`The race is full (${MAX_RACERS} racers)`); return; }
    openSheet(() => [
      ...sheetHead('Invite a racer', `Up to ${MAX_RACERS} people can race on this road. Anyone with the link can join, so send it only to them.`),
      el('div', { class: 'stack' },
        el('button', { class: 'btn btn-me btn-block', type: 'button', onclick: () => { copyInvite(); closeSheet(); } }, icon('copy'), el('span', { text: 'Copy invite link' })),
        navigator.share ? el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: () => { shareInvite(); closeSheet(); } }, icon('share'), el('span', { text: 'Share…' })) : null),
    ]);
  }

  /* ---------------- The road (virtualised for hundreds of levels) ---------------- */
  const PATTERN = [0.4, 0.85, 0.4, -0.4, -0.85, -0.4];
  const Road = { built: false, svg: null, deco: null, layer: null, pinLayer: null, pins: {}, pts: [], finish: null, W: 0, range: null, lastMe: null };

  function ensureRoad() {
    const wrap = $('#path');
    if (Road.built && Road.layer && wrap.contains(Road.layer)) return wrap;
    wrap.replaceChildren();
    Road.svg = svg('svg', { class: 'road', 'aria-hidden': 'true' });
    Road.deco = el('div');
    Road.layer = el('div');
    Road.pinLayer = el('div');
    Road.pins = {};
    wrap.append(Road.svg, Road.deco, Road.layer, Road.pinLayer);
    Road.built = true;
    return wrap;
  }

  function renderPath(opts = {}) {
    const L = list();
    const wrap = $('#path');
    if (!L.length) {
      Road.built = false; Road.pts = [];
      wrap.style.height = '';
      wrap.replaceChildren(el('div', { class: 'card empty' },
        el('div', { class: 'empty-art' }, icon('flag')),
        el('h3', { text: 'Build your road' }),
        el('p', { text: 'Add chapters, mock tests or revision goals. Each one becomes a level. Whoever clears more, leads.' }),
        el('button', { class: 'btn btn-ink', type: 'button', onclick: openAdd }, icon('plus'), el('span', { text: 'Add first targets' }))));
      return;
    }
    ensureRoad();
    const W = wrap.clientWidth || 360;
    const amp = Math.min(150, W / 2 - 60);
    Road.W = W;
    Road.pts = L.map((_, i) => ({ x: W / 2 + PATTERN[i % 6] * amp, y: ROAD_TOP + i * ROAD_GAP }));
    Road.finish = { x: W / 2, y: ROAD_TOP + L.length * ROAD_GAP + 10 };
    const startPt = { x: Road.pts[0].x, y: 26 };
    const all = [startPt, ...Road.pts, Road.finish];
    const H = Road.finish.y + 90;
    wrap.style.height = H + 'px';

    const seg = arr => arr.reduce((d, p, i) => {
      if (!i) return `M${p.x.toFixed(1)},${p.y}`;
      const q = arr[i - 1], dy = (p.y - q.y) / 2;
      return `${d} C${q.x.toFixed(1)},${q.y + dy} ${p.x.toFixed(1)},${p.y - dy} ${p.x.toFixed(1)},${p.y}`;
    }, '');
    const myCur = curIndex(S.me.pid, L);
    const fullD = seg(all);
    const cs = getComputedStyle(document.body);
    Road.svg.setAttribute('width', W); Road.svg.setAttribute('height', H); Road.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const grad = svg('linearGradient', { id: 'meGrad', x1: '0', y1: '0', x2: '0', y2: '1' },
      svg('stop', { offset: '0', 'stop-color': cs.getPropertyValue('--me1').trim() || '#2FB58C' }),
      svg('stop', { offset: '1', 'stop-color': cs.getPropertyValue('--me2').trim() || '#0B6E5B' }));
    const kids = [svg('defs', {}, grad), svg('path', { class: 'r-shadow', d: fullD, transform: 'translate(0,5)' }), svg('path', { class: 'r-base', d: fullD })];
    const progressPts = all.slice(0, Math.min(myCur, L.length) + 1 + (myCur >= L.length ? 1 : 0));
    if (myCur > 0 && progressPts.length > 1) kids.push(svg('path', { class: 'r-me', d: seg(progressPts), stroke: 'url(#meGrad)' }));
    kids.push(svg('path', { class: 'r-dash', d: fullD }));
    Road.svg.replaceChildren(...kids);

    const won = myCur >= L.length;
    Road.deco.replaceChildren(
      el('div', { class: 'start-pill', text: 'START', style: { left: startPt.x + 'px', top: startPt.y + 'px' } }),
      el('div', { class: 'node finish' + (won ? ' won' : ''), style: { left: Road.finish.x + 'px', top: Road.finish.y + 'px' }, 'aria-label': 'Finish' }, icon('trophy')));

    Road.range = null;
    paintWindow();
    placePins();

    if (opts.scroll !== 'none' && Road.lastMe !== myCur) {
      Road.lastMe = myCur;
      requestAnimationFrame(() => scrollToLevel(myCur, !opts.instant));
    }
  }

  function levelY(i) { return i >= Road.pts.length ? Road.finish.y : Road.pts[i].y; }
  function scrollToLevel(i, smooth = true) {
    const wrap = $('#path');
    if (!Road.pts.length) return;
    const y = wrap.getBoundingClientRect().top + scrollY + levelY(i) - innerHeight * 0.52;
    scrollTo({ top: Math.max(0, y), behavior: smooth ? 'smooth' : 'auto' });
  }

  function paintWindow() {
    if (!Road.built || !Road.pts.length) return;
    const L = list();
    const wrap = $('#path');
    const top = wrap.getBoundingClientRect().top;
    const y0 = -top - WINDOW_PAD, y1 = -top + innerHeight + WINDOW_PAD;
    const i0 = Math.max(0, Math.floor((y0 - ROAD_TOP) / ROAD_GAP));
    const i1 = Math.min(L.length - 1, Math.ceil((y1 - ROAD_TOP) / ROAD_GAP));
    if (Road.range && Road.range[0] === i0 && Road.range[1] === i1) return;
    Road.range = [i0, i1];
    const me = S.me.pid, oth = others(), myCur = curIndex(me, L), W = Road.W;
    const frag = document.createDocumentFragment();
    for (let i = i0; i <= i1; i++) {
      const t = L[i], p = Road.pts[i];
      if (!t || !p) continue;
      const mine = isDone(me, t.id);
      const by = oth.filter(pid => isDone(pid, t.id));
      const current = !mine && i === myCur;
      const locked = !mine && !current && !S.prefs.freeOrder;
      const cls = 'node' + (mine ? ' is-done' : current ? ' is-current' : '') + (i + 1 >= 100 ? ' n3' : '');
      const node = el('button', {
        class: cls, type: 'button', 'data-i': String(i),
        'aria-label': `Level ${i + 1}: ${t.title}${mine ? ', cleared by you' : ''}${by.length ? `, cleared by ${by.map(nameOf).join(', ')}` : ''}`,
        style: { left: p.x + 'px', top: p.y + 'px' },
        onclick: () => openNode(t.id),
      }, mine ? icon('check') : String(i + 1));
      if (by.length) node.append(el('span', { class: 'badges' }, by.map(pid => el('span', { class: `badge ${role(pid)}`, title: `${nameOf(pid)} cleared this` }, icon('check')))));
      frag.append(node);

      const side = p.x > W / 2 ? 'left' : 'right';
      const space = side === 'right' ? W - (p.x + 34 + 16) : p.x - 34 - 16;
      const pos = side === 'right' ? { left: (p.x + 50) + 'px' } : { right: (W - p.x + 50) + 'px' };
      frag.append(el('button', {
        class: `label ${side}${locked ? ' locked' : ''}`, type: 'button', tabindex: '-1',
        style: { top: p.y + 'px', maxWidth: Math.max(110, space) + 'px', ...pos },
        onclick: () => openNode(t.id),
      },
        el('div', { class: 'label-title', text: t.title }),
        el('div', { class: 'label-sub', style: { '--sd': SUBJ[t.subject].color } }, el('span', { class: 'subj-dot' }), el('span', { text: SUBJ[t.subject].label }))));
    }
    Road.layer.replaceChildren(frag);
  }

  // Location pins (persistent elements so they glide when someone moves)
  function placePins() {
    if (!Road.built || !Road.pts.length) return;
    const L = list(), act = active();
    for (const pid of Object.keys(Road.pins)) if (!act.includes(pid)) { Road.pins[pid].remove(); delete Road.pins[pid]; }
    const groups = new Map();
    for (const pid of act) { const c = curIndex(pid, L); if (!groups.has(c)) groups.set(c, []); groups.get(c).push(pid); }
    for (const [idx, pids] of groups) {
      pids.sort((x, y) => (x === S.me.pid) - (y === S.me.pid)); // me last → drawn on top
      pids.forEach((pid, k) => placePin(pid, idx, (k - (pids.length - 1) / 2) * 58));
    }
  }
  function placePin(pid, idx, dx) {
    const name = nameOf(pid);
    const isMe = pid === S.me.pid;
    let pin = Road.pins[pid];
    if (!pin) {
      pin = el('div', { class: 'pin' });
      Road.pins[pid] = pin;
      Road.pinLayer.append(pin);
    }
    pin.className = `pin ${isMe ? 'me' : 'pa'} ${role(pid)}`;
    pin.style.zIndex = isMe ? '6' : '5';
    const face = el('div', { class: 'pin-face' });
    if (photoOf(pid)) face.append(el('img', { src: photoOf(pid), alt: '', draggable: 'false' })); else face.textContent = initial(name);
    pin.replaceChildren(el('button', { class: 'pin-btn', type: 'button', 'aria-label': `${isMe ? 'You' : name} — where ${isMe ? 'you are' : 'they are'} now`, onclick: () => openPlayer(pid) },
      el('span', { class: 'pin-name' },
        !isMe ? el('span', { class: 'online-dot' + (isOnline(pid) ? ' on' : '') }) : null,
        el('span', { text: isMe ? `${name} (you)` : name })),
      el('div', { class: 'pin-head' }, face)));
    const p = idx >= Road.pts.length ? { x: Road.finish.x, y: Road.finish.y - 42 } : { x: Road.pts[idx].x, y: Road.pts[idx].y - 34 };
    const x = Math.min(Road.W - 28, Math.max(28, p.x + dx));
    pin.style.left = x + 'px';
    pin.style.top = (p.y + 2) + 'px';
  }

  function renderJump() {
    const nav = $('#jump');
    const L = list();
    if (L.length < 4) { nav.hidden = true; return; }
    nav.hidden = false;
    const me = S.me.pid;
    const btn = (pid, label) => el('button', { type: 'button', 'aria-label': label, title: label, onclick: () => scrollToLevel(curIndex(pid, list())) },
      avatar(pid), pid !== me ? el('span', { class: 'online-dot' + (isOnline(pid) ? ' on' : '') }) : null);
    nav.replaceChildren(
      el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Back to top', onclick: () => scrollTo({ top: 0, behavior: 'smooth' }) }, icon('up')),
      ...others().map(pid => btn(pid, `Go to ${nameOf(pid)}`)),
      btn(me, 'Go to me'));
  }

  /* ---------------- Sheet (modal) ---------------- */
  let sheetReturn = null;
  function openSheet(build) {
    sheetReturn = document.activeElement;
    const body = $('#sheetBody');
    body.replaceChildren(...[].concat(build()).filter(Boolean));
    $('#sheet').hidden = false;
    document.body.style.overflow = 'hidden';
    const f = body.querySelector('[autofocus]') || body.querySelector('button, input, textarea');
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 30);
  }
  function closeSheet() {
    $('#sheet').hidden = true;
    document.body.style.overflow = '';
    if (sheetReturn && sheetReturn.focus && document.contains(sheetReturn)) sheetReturn.focus({ preventScroll: true });
  }
  const sheetHead = (title, sub) => [
    el('div', { class: 'sheet-head' },
      el('h2', { id: 'sheetTitle', text: title }),
      el('button', { class: 'close-btn', type: 'button', 'aria-label': 'Close', onclick: closeSheet }, icon('close'))),
    sub ? el('p', { class: 'sub', text: sub }) : null,
  ];
  function subjectChips(selected, onPick) {
    const wrap = el('div', { class: 'chips', role: 'group', 'aria-label': 'Subject' });
    SUBJECTS.forEach(s => {
      const b = el('button', { class: 'chip', type: 'button', 'aria-pressed': String(s.id === selected), onclick: () => {
        wrap.querySelectorAll('.chip').forEach(c => c.setAttribute('aria-pressed', 'false'));
        b.setAttribute('aria-pressed', 'true'); onPick(s.id);
      } }, el('span', { class: 'subj-dot', style: { '--sd': s.color } }), s.label);
      wrap.append(b);
    });
    return wrap;
  }

  function openAdd() {
    let subject = 'phy', bulk = false;
    openSheet(() => {
      const single = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.title), placeholder: 'e.g. Rotational Motion — PYQs', autofocus: true, enterkeyhint: 'done' });
      const many = el('textarea', { class: 'textarea', placeholder: 'One target per line\nCurrent Electricity — NCERT\nChemical Bonding — 60 MCQs\nHuman Physiology — revision\nFull mock test #3' });
      const singleF = el('label', { class: 'field' }, el('span', { text: 'Target' }), single);
      const manyF = el('label', { class: 'field', hidden: true }, el('span', { text: 'Targets' }), many, el('span', { class: 'hint', text: 'Each line becomes its own level, in this order. Paste hundreds at once if you like.' }));
      const segBtns = ['One', 'Many'].map((t, i) => el('button', { type: 'button', 'aria-pressed': String(i === 0), onclick: () => {
        bulk = i === 1; segBtns.forEach((b, j) => b.setAttribute('aria-pressed', String(j === i)));
        singleF.hidden = bulk; manyF.hidden = !bulk; (bulk ? many : single).focus();
      } }, t));
      const submit = () => {
        const raw = bulk ? many.value.split('\n') : [single.value];
        const titles = raw.map(x => str(x.replace(/^\s*(?:[-*•]|\d+[.)])\s*/, ''), LIMITS.title)).filter(Boolean);
        if (!titles.length) { toast('Write at least one target'); return; }
        const n = addTargets(titles, subject);
        closeSheet();
        commit({ scroll: 'none' });
        if (n) toast(`${n} level${n > 1 ? 's' : ''} added to the road`);
      };
      single.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
      return [
        ...sheetHead('Add targets', 'New levels are added at the end of the road for every racer.'),
        el('div', { class: 'seg' }, segBtns),
        singleF, manyF,
        el('div', { class: 'field' }, el('span', { text: 'Subject' }), subjectChips(subject, s => (subject = s))),
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: submit }, icon('plus'), el('span', { text: 'Add to road' })),
      ];
    });
  }

  function openNode(id) {
    const L = list();
    const t = S.doc.targets[id];
    if (!t || t.deleted) return;
    const i = L.indexOf(t), me = S.me.pid;
    const who = pid => {
      const e = doneRow(pid)[id], on = !!(e && e.on);
      return el('div', { class: `who ${role(pid)}` },
        avatar(pid),
        el('div', {}, el('div', { class: 'who-name', text: pid === me ? 'You' : nameOf(pid) }), el('div', { class: 'who-state', text: on ? `Cleared · ${fmtFull(e.at)}` : 'Not yet' })),
        el('div', { class: 'who-check' + (on ? ' on' : '') }, icon('check')));
    };
    openSheet(() => {
      const actions = [];
      if (canTick(t, L)) {
        actions.push(el('button', { class: 'btn btn-me btn-block', type: 'button', onclick: () => complete(t.id) }, icon('check'), el('span', { text: 'Mark as cleared' })));
      } else if (isDone(me, id)) {
        const n = backList(t, L).length;
        actions.push(el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: () => moveBack(t) }, icon('back'),
          el('span', { text: n > 1 ? `Not done — move me back here (${n} levels)` : 'Not done — undo this level' })));
      } else {
        actions.push(el('p', { class: 'note', text: `Locked. Clear level ${curIndex(me, L) + 1} first — or turn on free order in settings.` }));
      }
      return [
        el('div', { class: 'score-tag', text: `Level ${i + 1} · ${SUBJ[t.subject].label}` }),
        ...sheetHead(t.title),
        el('div', { class: 'who-list' }, [me, ...others()].map(who)),
        el('div', { class: 'stack' }, actions),
        el('div', { class: 'subtle-actions' },
          el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => openEdit(id) }, el('span', { text: 'Edit' })),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: () => confirmSheet('Delete this level?', `“${t.title}” will be removed for every racer.`, 'Delete', () => {
            S.doc.targets[id] = { ...t, title: '', deleted: true, u: stamp() }; touch('t', id);
            commit({ scroll: 'none' }); toast('Level deleted');
          }) }, el('span', { text: 'Delete' }))),
      ];
    });
  }

  // Where a racer is, when they got there, and their recent clears.
  function openPlayer(pid) {
    const L = list(), name = nameOf(pid), isMe = pid === S.me.pid;
    if (!name) return;
    const cur = curIndex(pid, L), done = doneCount(pid, L), hist = clears(pid);
    const lastAt = hist.length ? hist[0].at : 0;
    const here = cur >= L.length ? null : L[cur];
    const lastDone = isMe ? [...L].reverse().find(t => isDone(pid, t.id)) : null;
    openSheet(() => [
      el('div', { class: 'sheet-head' }, el('span'), el('button', { class: 'close-btn', type: 'button', 'aria-label': 'Close', onclick: closeSheet }, icon('close'))),
      el('div', { class: `player-top ${role(pid)}` }, avatar(pid, 'xl'),
        el('div', { class: 'ptxt' }, el('h2', { id: 'sheetTitle', text: isMe ? `${name} (you)` : name }),
          el('div', { class: 'presence' }, !isMe ? el('span', { class: 'online-dot' + (isOnline(pid) ? ' on' : '') }) : null, presenceText(pid)))),
      el('div', { class: 'stats' },
        el('div', { class: 'stat' }, el('b', { text: L.length ? (cur >= L.length ? 'Done' : String(cur + 1)) : '—' }), el('span', { text: 'On level' })),
        el('div', { class: 'stat' }, el('b', { text: `${done}` }), el('span', { text: `Cleared / ${L.length}` })),
        el('div', { class: 'stat' }, el('b', { text: `+${todayCount(pid)}` }), el('span', { text: 'Today' }))),
      L.length ? el('button', { class: `where ${role(pid)}`, type: 'button', onclick: () => { closeSheet(); scrollToLevel(cur); } },
        el('small', { text: cur >= L.length ? 'Finished the road' : `Now at level ${cur + 1}` }),
        el('strong', { text: here ? here.title : 'Every target cleared' }),
        el('em', { text: lastAt ? `Reached here on ${fmtFull(lastAt)}` : 'At the start — no level cleared yet' })) : null,
      hist.length ? el('div', { class: 'h3', text: 'Recent clears' }) : null,
      hist.length ? el('ul', { class: `history ${role(pid)}` }, hist.slice(0, 8).map(h => el('li', {},
        el('span', { class: 'h-lvl', text: String(h.i + 1) }),
        el('div', {}, el('div', { class: 'h-title', text: h.t.title }), el('div', { class: 'h-time', text: fmtFull(h.at) }))))) : null,
      isMe ? el('div', { class: 'stack', style: { marginTop: '16px' } },
        lastDone ? el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: () => moveBack(lastDone) }, icon('back'), el('span', { text: `Marked by mistake? Undo level ${L.indexOf(lastDone) + 1}` })) : null,
        el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: openProfile }, el('span', { text: 'Edit photo & name' }))) : null,
    ]);
  }

  function complete(id) {
    const me = S.me.pid;
    const leading = () => { const st = standings(list()); return others().length > 0 && st[0].pid === me && st[0].n > (st[1] ? st[1].n : 0); };
    const ledBefore = leading();
    setDone(id, true);
    closeSheet();
    commit();
    const L = list();
    burst();
    if (doneCount(me, L) === L.length) toast('Road complete. Selection mode: ON.');
    else if (!ledBefore && leading()) toast('You took the lead!');
    else toast(`Level ${L.findIndex(t => t.id === id) + 1} cleared · ${fmtShort(Date.now())}`);
  }

  function openEdit(id) {
    const t = S.doc.targets[id];
    if (!t) return;
    let subject = t.subject;
    openSheet(() => {
      const input = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.title), autofocus: true });
      input.value = t.title;
      const saveIt = () => {
        const title = str(input.value, LIMITS.title);
        if (!title) { toast('Title can’t be empty'); return; }
        S.doc.targets[id] = { ...t, title, subject, u: stamp() }; touch('t', id);
        closeSheet(); commit({ scroll: 'none' }); toast('Saved');
      };
      input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); saveIt(); } });
      return [
        ...sheetHead('Edit level'),
        el('label', { class: 'field' }, el('span', { text: 'Target' }), input),
        el('div', { class: 'field' }, el('span', { text: 'Subject' }), subjectChips(subject, s => (subject = s))),
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: saveIt }, el('span', { text: 'Save' })),
      ];
    });
  }

  function openProfile() {
    openSheet(() => {
      const ed = profileEditor(S.me.name, photoOf(S.me.pid));
      const saveIt = () => {
        const n = str(ed.nameIn.value, LIMITS.name);
        if (!n) { ed.nameIn.focus(); toast('Enter your name'); return; }
        setProfile(n, ed.photo); closeSheet(); commit({ scroll: 'none' }); toast('Profile updated');
      };
      ed.nameIn.addEventListener('keydown', e => { if (e.key === 'Enter') saveIt(); });
      return [...sheetHead('Your profile', 'Other racers see this photo and name on the road.'), ed.node,
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: saveIt }, el('span', { text: 'Save profile' }))];
    });
  }

  function confirmSheet(title, text, okLabel, onOk, extra) {
    openSheet(() => [
      ...sheetHead(title, text),
      el('div', { class: 'stack' },
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: () => { closeSheet(); onOk(); } }, el('span', { text: okLabel })),
        extra || null,
        el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: closeSheet }, el('span', { text: 'Cancel' }))),
    ]);
  }

  /* ---------------- Leaving a race ---------------- */
  function eraseLocal() {
    stopSync();
    try { localStorage.removeItem(STORE); localStorage.removeItem(BACKUP); localStorage.setItem(LEFT, '1'); } catch (e) {}
    const theme = S.prefs.theme;
    S = defaults(); S.prefs.theme = theme; save(); invalidate(); Road.lastMe = null; Road.built = false;
    render();
    toast('You left the race');
  }
  function markLeft() {
    S.doc.players[S.me.pid] = { name: '', left: true, u: stamp(), joined: (S.doc.players[S.me.pid] || {}).joined || 0 };
    touch('p');
    S.leaving = true;
  }
  function leaveRace() {
    if (!others().length) {
      confirmSheet('Leave this race?', 'You’re the only racer. Everything will be erased from this phone.', 'Leave and erase', eraseLocal);
      return;
    }
    confirmSheet('Leave this race?', 'Your name, photo and progress will be removed for everyone, and the race will be erased from this phone. Keep the app open for a few seconds after tapping.', 'Leave race', async () => {
      markLeft(); commit({ scroll: 'none' });
      toast('Leaving…');
      const sent = Sync.live() || await Relay.flush();
      if (sent) setTimeout(eraseLocal, 2500);
      else toast('Couldn’t reach the others yet — it will finish next time you’re online');
    }, el('button', { class: 'btn btn-danger btn-block', type: 'button', onclick: () => { closeSheet(); eraseLocal(); } }, el('span', { text: 'Only erase from this phone' })));
  }

  /* ---------------- Install (PWA) ---------------- */
  let installEvt = null;
  window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvt = e; });
  window.addEventListener('appinstalled', () => { installEvt = null; toast('Installed — find Selection Race on your home screen'); });
  const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  function installGroup() {
    if (isStandalone()) return el('div', { class: 'set-group' }, el('h3', { text: 'App installed' }), el('p', { style: { margin: '0' }, text: 'You’re using the installed app. It works offline too.' }));
    const body = [el('h3', { text: 'Install the app' })];
    if (installEvt) {
      body.push(el('p', { text: 'Adds Selection Race to your home screen. Opens full-screen and works offline.' }),
        el('button', { class: 'btn btn-me btn-sm', type: 'button', onclick: async () => {
          const e = installEvt; installEvt = null;
          try { e.prompt(); await e.userChoice; } catch (err) {}
          closeSheet();
        } }, icon('download'), el('span', { text: 'Install app' })));
    } else if (isIOS()) {
      body.push(el('p', { style: { margin: '0' }, text: 'In Safari: tap the Share button, then “Add to Home Screen”. On iPhone the home-screen app keeps separate data from Safari — install first, then create or join the race inside the app (or move it over with a backup).' }));
    } else {
      body.push(el('p', { style: { margin: '0' }, text: 'Open your browser menu (⋮) and choose “Install app” or “Add to Home screen”.' }));
    }
    return el('div', { class: 'set-group' }, body);
  }

  const raceCode = () => (S.room.id.slice(0, 4) + '-' + S.room.id.slice(4, 8)).toUpperCase();
  function syncCheckGroup() {
    const live = [...Sync.livePids()].map(nameOf).filter(Boolean);
    const direct = live.length ? `Connected to ${live.join(', ')}` : ({ connecting: 'Connecting…', waiting: 'Nobody else online right now', offline: 'Offline', dup: 'Open in another tab', nolib: 'Not available on this browser', off: 'Off' }[Sync.status] || 'Not connected');
    const relay = ({ ok: 'Connected', connecting: 'Connecting…', offline: 'Offline', off: 'Off', error: 'Can’t reach it right now' }[Relay.status]) + (Relay.lastRecv ? ` · got an update ${ago(Relay.lastRecv)}` : '');
    const pend = Relay.pending();
    const row = (k, v) => [el('dt', { text: k }), el('dd', { text: v })];
    return el('div', { class: 'set-group' },
      el('h3', { text: 'Sync check' }),
      el('p', { text: 'If someone’s progress isn’t showing, compare the race code on both phones first — it must be the same. If it isn’t, they’re in a different race: open your invite link on their phone.' }),
      el('dl', { class: 'kv' },
        row('Race code', raceCode()),
        row('Direct link', direct),
        row('Mailbox relay', relay),
        row('Waiting to send', pend ? `${pend} change${pend > 1 ? 's' : ''}` : 'Nothing — all sent'),
        Relay.err && Relay.status === 'ok' ? row('Note', Relay.err) : null,
        row('App version', String(APP_VERSION))),
      Sync.oldPeer ? el('p', { class: 'note', style: { margin: '0 0 12px' }, text: 'A racer is using an old version of the app. Ask them to close it fully and open it again (twice if needed).' }) : null,
      el('button', { class: 'btn btn-ink btn-sm', type: 'button', onclick: () => { S.relay.snap = 0; save(); Sync.start(); Relay.start(); closeSheet(); toast('Syncing everything now…'); } }, el('span', { text: 'Sync now' })));
  }

  /* ---------------- Settings ---------------- */
  function openSettings() {
    openSheet(() => {
      const sw = el('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(S.prefs.freeOrder), 'aria-label': 'Free order', onclick: () => {
        S.prefs.freeOrder = !S.prefs.freeOrder; sw.setAttribute('aria-checked', String(S.prefs.freeOrder)); save(); render({ scroll: 'none' });
      } });
      const themeBtns = [['system', 'Auto'], ['light', 'Light'], ['dark', 'Dark']].map(([v, label]) => el('button', { type: 'button', 'data-v': v, 'aria-pressed': String(S.prefs.theme === v), onclick: () => {
        setTheme(v); themeBtns.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v)));
      } }, label));
      const pasteBox = el('textarea', { class: 'textarea mono', placeholder: 'Paste a racer’s sync code here', style: { minHeight: '90px' } });
      const fileIn = el('input', { type: 'file', accept: 'application/json,.json', hidden: true, onchange: () => importFile(fileIn.files[0]) });
      return [
        ...sheetHead('Settings'),
        el('div', { class: 'set-group' },
          el('div', { class: 'toggle-row' },
            el('div', { class: 'row', style: { flexWrap: 'nowrap', minWidth: '0' } }, avatar(S.me.pid),
              el('div', { style: { minWidth: '0' } }, el('h3', { text: S.me.name }), el('p', { style: { margin: '0' }, text: 'Photo & name other racers see' }))),
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: openProfile }, el('span', { text: 'Edit' })))),
        syncCheckGroup(),
        el('div', { class: 'set-group' }, el('h3', { text: 'Appearance' }), el('p', { text: 'Auto follows your phone’s setting.' }), el('div', { class: 'seg' }, themeBtns)),
        installGroup(),
        el('div', { class: 'set-group' },
          el('h3', { text: `Racers · ${active().length} of ${MAX_RACERS}` }),
          el('p', { text: 'Anyone with the invite link can join, until the race is full — share it only with your racers.' }),
          el('div', { class: 'racers', style: { marginBottom: '12px' } }, active().map(pid => el('div', { class: `who ${role(pid)}` }, avatar(pid),
            el('div', {}, el('div', { class: 'who-name', text: pid === S.me.pid ? `${nameOf(pid)} (you)` : nameOf(pid) }), el('div', { class: 'who-state', text: presenceText(pid) }))))),
          active().length < MAX_RACERS ? el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: copyInvite }, icon('link'), el('span', { text: 'Copy invite link' })),
            navigator.share ? el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: shareInvite }, icon('share'), el('span', { text: 'Share' })) : null) : null),
        el('div', { class: 'set-group' },
          el('div', { class: 'toggle-row' },
            el('div', {}, el('h3', { text: 'Free order' }), el('p', { style: { margin: '0' }, text: 'Clear levels in any order instead of one by one.' })),
            sw)),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Manual sync' }),
          el('p', { text: 'Live sync works when racers have the app open at the same time. If it can’t connect, send your sync code over WhatsApp and paste theirs here.' }),
          el('div', { class: 'stack' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => copyText(syncCode(), 'Sync code copied') }, icon('copy'), el('span', { text: 'Copy my sync code' })),
            pasteBox,
            el('button', { class: 'btn btn-ink btn-sm', type: 'button', onclick: () => { if (applySyncCode(pasteBox.value)) pasteBox.value = ''; } }, el('span', { text: 'Merge pasted code' })))),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Backup' }),
          el('p', { text: 'Your data stays on this phone even after closing the app. Download a backup now and then in case you clear browser data or change phones.' }),
          el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: exportFile }, el('span', { text: 'Download backup' })),
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => fileIn.click() }, el('span', { text: 'Restore backup' })),
            fileIn)),
        vaultList().filter(v => v.st.room.id !== S.room.id).length ? el('div', { class: 'set-group' },
          el('h3', { text: 'Earlier races on this phone' }),
          el('p', { text: 'Kept automatically whenever a race was replaced. Restoring keeps the current one here too.' }),
          el('div', { class: 'stack' }, vaultList().filter(v => v.st.room.id !== S.room.id).map(v => el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => confirmSheet('Restore this race?', vaultLabel(v), 'Restore', () => restoreFromVault(v)) }, el('span', { text: vaultLabel(v) }))))) : null,
        el('div', { class: 'set-group' },
          el('h3', { text: 'Leave race' }),
          el('p', { text: 'Removes your name, photo and progress for everyone, and erases the race from this phone.' }),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: leaveRace }, el('span', { text: 'Leave this race' }))),
        el('p', { class: 'hint', style: { textAlign: 'center', marginTop: '6px' }, text: `Race code ${raceCode()}` }),
      ];
    });
  }

  function syncCode() { return 'SR1.' + b64urlEncode(JSON.stringify({ r: S.room.id, d: S.doc })); }
  function applySyncCode(text) {
    try {
      const raw = String(text || '').trim();
      if (!raw.startsWith('SR1.') || raw.length > LIMITS.msg * 1.4) throw 0;
      const obj = JSON.parse(b64urlDecode(raw.slice(4)));
      if (!obj || obj.r !== S.room.id) { toast('That code is from a different race'); return false; }
      const d = sanitizeDoc(obj.d);
      if (!d) throw 0;
      const ev = mergeDoc(S.doc, d);
      invalidate(); save(); render({ scroll: 'none' }); Sync.broadcast(); Sync.dialAll();
      toast(ev.length ? 'Merged — you’re in sync' : 'Already up to date');
      return true;
    } catch (e) { toast('That doesn’t look like a valid sync code'); return false; }
  }
  function exportFile() {
    const blob = new Blob([JSON.stringify({ app: 'selection-race', v: 3, exportedAt: new Date().toISOString(), me: S.me, room: S.room, host: S.host, doc: S.doc, prefs: S.prefs }, null, 2)], { type: 'application/json' });
    const a = el('a', { href: URL.createObjectURL(blob), download: `selection-race-backup-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  function importFile(file) {
    if (!file) return;
    if (file.size > LIMITS.msg) { toast('File is too large'); return; }
    file.text().then(txt => {
      const o = JSON.parse(txt);
      if (!o || o.app !== 'selection-race') throw 0;
      const d = sanitizeDoc(o.doc);
      if (!d) throw 0;
      const pid = o.me && (o.me.pid || o.me.slot);
      if (hasRace(S) && o.room && o.room.id === S.room.id) {
        mergeDoc(S.doc, d); invalidate(); save(); render({ scroll: 'none' }); Sync.broadcast(); closeSheet(); toast('Backup merged');
      } else if (o.room && isId(o.room.id) && isKey(o.room.key) && isPid(pid)) {
        const doRestore = () => {
          if (hasRace(S) && (list().length || others().length)) stash(JSON.stringify(S), 'replaced');
          try { localStorage.removeItem(LEFT); } catch (e) {}
          stopSync();
          S = { ...defaults(), me: { pid, name: str(o.me.name, LIMITS.name) || 'Me' }, room: { id: o.room.id, key: o.room.key }, doc: d, host: o.host === true,
            prefs: { freeOrder: !!(o.prefs && o.prefs.freeOrder), theme: S.prefs.theme } };
          invalidate(); save(); Road.lastMe = null; render(); startSync(); toast('Backup restored');
        };
        if (!hasRace(S)) doRestore();
        else confirmSheet('Restore a different race?', 'This backup is from another race. Your current race is kept in Settings → Earlier races, then replaced on this device.', 'Replace', doRestore);
      } else throw 0;
    }).catch(() => toast('Could not read that backup file'));
  }

  /* ---------------- Onboarding & join links ---------------- */
  function parseJoin() {
    const m = /^#join=([a-z0-9]{6,32})\.([a-z0-9]{16,64})(?:\.([a-z0-9]{1,16}))?$/.exec(location.hash);
    return m ? { id: m[1], key: m[2], via: m[3] || 'a' } : null;
  }
  function clearHash() { try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {} }
  let pendingJoin = null;
  function startRace(name, photo, join) {
    if (hasRace(S) && (list().length || others().length)) stash(JSON.stringify(S), 'replaced');
    try { localStorage.removeItem(LEFT); } catch (e) {}
    const prefs = S.prefs;
    S = { ...defaults(), prefs, me: { pid: randId(8), name } };
    if (join) { S.room = { id: join.id, key: join.key }; S.hint = join.via; S.host = false; S.claim = true; }
    else { S.room = { id: randId(10), key: randId(28) }; S.host = true; }
    setProfile(name, photo);
    invalidate(); save(); requestPersistence(); Road.lastMe = null; render(); startSync();
  }

  function restoreFromVault(entry) {
    if (hasRace(S) && (list().length || others().length)) stash(JSON.stringify(S), 'replaced');
    const theme = S.prefs.theme;
    stopSync();
    S = entry.st; S.prefs.theme = theme;
    try { localStorage.removeItem(LEFT); } catch (e) {}
    invalidate(); save(); Road.lastMe = null; Road.built = false; pendingJoin = null; render(); startSync();
    toast(`Race restored — ${raceSize(S)} levels`);
  }
  const vaultLabel = v => `${v.st.me.name} · ${raceSize(v.st)} level${raceSize(v.st) === 1 ? '' : 's'} · saved ${fmtShort(v.at)}`;
  const IN_APP = /FBAN|FBAV|Instagram|Line\/|Snapchat|MicroMessenger|WhatsApp|; wv\)/i.test(navigator.userAgent);
  const inAppNote = () => IN_APP ? el('p', { class: 'note', style: { margin: '0 0 16px' }, text: 'You’re inside another app’s browser. Data saved here can disappear. Open this link in Chrome or Safari (menu ⋮ → “Open in browser”), or install the app.' }) : null;

  function showOnboarding() {
    stopSync();
    $('#app').hidden = true;
    $('#jump').hidden = true;
    document.body.className = pendingJoin ? 'me-1' : 'me-0';
    const root = $('#onboard');
    root.hidden = false;
    const ed = profileEditor('', '');
    const vault = vaultList();
    const fileIn = el('input', { type: 'file', accept: 'application/json,.json', hidden: true, onchange: () => importFile(fileIn.files[0]) });
    const go = () => {
      const n = str(ed.nameIn.value, LIMITS.name);
      if (!n) { ed.nameIn.focus(); toast('Enter your name to begin'); return; }
      const j = pendingJoin; pendingJoin = null;
      startRace(n, ed.photo, j);
      toast(j ? 'Joined. Connecting to the race…' : 'Race created. Now invite your racers.');
    };
    ed.nameIn.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    const road = svg('svg', { class: 'ob-road', viewBox: '0 0 300 120', preserveAspectRatio: 'none' }, svg('path', { d: 'M40 78 C 70 78, 80 46, 110 46 S 160 74, 190 74 S 240 40, 270 40' }));
    root.replaceChildren(el('div', { class: 'onboard-card' },
      el('div', { class: 'ob-art', 'aria-hidden': 'true' }, road, el('span', { class: 'dot d1' }), el('span', { class: 'dot d2' }), el('span', { class: 'dot d3' }), el('span', { class: 'dot d4' })),
      el('h1', { text: pendingJoin ? 'You’ve been challenged.' : 'Race to selection, together.' }),
      el('p', { class: 'lede', text: pendingJoin
        ? 'You’re invited to a private race. Add your photo and name — that’s how you’ll appear on the road.'
        : `Set your targets, clear them level by level, and watch who’s ahead. Up to ${MAX_RACERS} racers, no sign-up, no server.` }),
      inAppNote(),
      vault.length ? el('div', { class: 'restore-box' },
        el('div', { class: 'h3', text: 'Your earlier race on this phone' }),
        el('div', { class: 'stack' }, vault.slice(0, 3).map(v => el('button', { class: 'btn btn-me btn-block', type: 'button', onclick: () => restoreFromVault(v) }, el('span', { text: `Restore: ${vaultLabel(v)}` }))))) : null,
      ed.node,
      el('button', { class: 'btn ' + (pendingJoin ? 'btn-me' : 'btn-ink') + ' btn-block', type: 'button', onclick: go }, el('span', { text: pendingJoin ? 'Join the race' : 'Start a new race' })),
      el('button', { class: 'linkish', style: { margin: '14px auto 0', display: 'block' }, type: 'button', onclick: () => fileIn.click() }, el('span', { text: 'Restore from a backup file' })), fileIn,
      el('p', { class: 'fine', text: 'Lost your race? Open a racer’s invite link and pick your name — your progress comes back.' })));
    setTimeout(() => ed.nameIn.focus(), 50);
  }

  function handleJoinLink() {
    const j = parseJoin();
    if (!j) return;
    clearHash();
    if (S.room && S.room.id === j.id) {
      if (!safeEq(S.room.key, j.key)) toast('Invite link doesn’t match this race');
      else if (!S.doc.players[j.via] && j.via !== S.me.pid) { S.hint = j.via; save(); }
      return;
    }
    if (!S.me || !S.room) { pendingJoin = j; return; }
    if (!others().length && !list().length) {
      // Fresh, empty race → just switch over silently
      startRace(S.me.name, photoOf(S.me.pid), j);
      return;
    }
    setTimeout(() => confirmSheet('Join the new race?', 'You opened an invite to a different race. Your current race will be downloaded as a backup, then replaced on this device.', 'Back up & join', () => {
      exportFile();
      stopSync();
      startRace(S.me.name, photoOf(S.me.pid), j);
    }), 300);
  }

  /* ---------------- Merging changes that arrive from other racers ---------------- */
  function applyIncoming(d) {
    const L0 = list(), before = Object.fromEntries(active().map(p => [p, curIndex(p, L0)]));
    const ev = mergeDoc(S.doc, d);
    if (!ev.length) return ev;
    invalidate(); save();
    Sync.broadcast(); // pass it on to anyone connected directly
    if (S.leaving) return ev;
    render({ scroll: 'none' });
    if (ev.some(e => e.type === 'player')) Sync.dialAll();
    const L = list();
    const joined = ev.find(e => e.type === 'player' && e.joined && e.pid !== S.me.pid);
    const left = ev.find(e => e.type === 'player' && e.left && e.pid !== S.me.pid);
    const mover = active().find(p => p !== S.me.pid && before[p] !== undefined && curIndex(p, L) !== before[p]);
    if (joined && nameOf(joined.pid)) toast(`${nameOf(joined.pid)} joined the race`);
    else if (left) toast('A racer left the race');
    else if (mover) toast(curIndex(mover, L) > before[mover] ? `${nameOf(mover)} moved to level ${Math.min(curIndex(mover, L) + 1, L.length)}` : `${nameOf(mover)} moved back to level ${curIndex(mover, L) + 1}`);
    else if (ev.some(e => e.type === 'target')) toast('The road was updated');
    return ev;
  }

  /* ---------------- Live sync over WebRTC (PeerJS), as a small mesh ---------------- */
  const STATUS = {
    off: 'Solo', connecting: 'Connecting…', waiting: 'Racers away', live: 'Live',
    offline: 'Offline', dup: 'Open elsewhere', nolib: 'Manual sync', synced: 'Synced',
  };
  const peerIdFor = async pid => 'sr2-' + (await sha256hex(`selection-race|${S.room.id}|${S.room.key}|${pid}`)).slice(0, 40);
  const Sync = {
    peer: null, conns: new Set(), status: 'off', retryT: 0, restartT: 0, pingT: 0, gen: 0, full: false, oldPeer: 0,
    set(s) {
      const was = this.status;
      this.status = s;
      this.paintStatus();
      if (was !== s && S.me && S.room && !$('#app').hidden) { renderScore(); renderJump(); placePins(); }
    },
    paintStatus() {
      const pill = $('#statusPill'); if (!pill) return;
      let s = this.status;
      if (!navigator.onLine && s !== 'live') s = 'offline';
      else if (s !== 'live' && Relay.status === 'ok') s = 'synced';
      pill.dataset.s = s;
      const n = this.livePids().size;
      pill.querySelector('.status-text').textContent = s === 'offline' ? 'Offline · saved' : s === 'live' && n > 1 ? `Live · ${n}` : (STATUS[s] || s);
    },
    livePids() { const out = new Set(); for (const c of this.conns) if (c.open && c._authed) out.add(c._pid); return out; },
    live() { return this.livePids().size > 0; },
    refreshStatus() {
      if (!this.peer) return;
      this.set(this.live() ? 'live' : this.peer.open ? 'waiting' : 'connecting');
      if (S.me && S.room && !$('#app').hidden) { renderScore(); renderJump(); placePins(); }
    },
    // Who we try to reach: every active racer, plus whoever invited us.
    targets() {
      const t = new Set(active().filter(p => p !== S.me.pid));
      if (S.hint && S.hint !== S.me.pid && !(S.doc.players[S.hint] && S.doc.players[S.hint].left)) t.add(S.hint);
      return t;
    },
    async start() {
      this.stop();
      if (!S.me || !S.room) return;
      if (typeof window.Peer !== 'function' || !window.crypto || !crypto.subtle) { this.set('nolib'); return; }
      if (!navigator.onLine) { this.set('offline'); return; }
      const gen = ++this.gen;
      // Peer IDs are derived from the secret key too, so only link-holders can even find each other.
      const myId = await peerIdFor(S.me.pid);
      if (gen !== this.gen) return;
      this.set('connecting');
      let peer;
      try { peer = new window.Peer(myId, { debug: 0 }); } catch (e) { this.set('offline'); this.restartLater(15000); return; }
      this.peer = peer;
      peer.on('open', () => { if (this.peer !== peer) return; this.set(this.live() ? 'live' : 'waiting'); this.dialAll(); });
      peer.on('connection', c => { if (this.peer === peer) this.attach(c, null); });
      peer.on('disconnected', () => { if (this.peer === peer && !peer.destroyed) setTimeout(() => { try { if (this.peer === peer && !peer.destroyed) peer.reconnect(); } catch (e) {} }, 4000); });
      peer.on('error', err => {
        if (this.peer !== peer) return;
        const t = err && err.type;
        if (t === 'peer-unavailable') { /* that racer is offline; retried on the dial timer */ }
        else if (t === 'unavailable-id') { this.set('dup'); this.restartLater(20000); }
        else if (['network', 'server-error', 'socket-error', 'socket-closed', 'browser-incompatible'].includes(t)) { if (!this.live()) this.set('offline'); this.restartLater(12000); }
      });
      clearInterval(this.pingT);
      this.pingT = setInterval(() => this.heartbeat(), 15000);
    },
    stop() {
      this.gen++;
      clearTimeout(this.retryT); clearTimeout(this.restartT); clearInterval(this.pingT);
      for (const c of this.conns) { try { c.close(); } catch (e) {} }
      this.conns.clear();
      if (this.peer) { try { this.peer.destroy(); } catch (e) {} }
      this.peer = null;
      this.set('off');
    },
    restartLater(ms) { clearTimeout(this.restartT); this.restartT = setTimeout(() => this.start(), ms); },
    async dialAll() {
      const p = this.peer;
      clearTimeout(this.retryT);
      if (!p || p.destroyed || p.disconnected || !p.open) return;
      const busy = new Set();
      for (const c of this.conns) if (!c._closed) busy.add(c._pid || c._target);
      let missing = 0;
      for (const pid of this.targets()) {
        if (busy.has(pid)) continue;
        missing++;
        try {
          const id = await peerIdFor(pid);
          if (this.peer !== p) return;
          this.attach(p.connect(id, { reliable: true, serialization: 'json' }), pid);
        } catch (e) {}
      }
      const anyMissing = missing > 0 || [...this.targets()].some(pid => !this.livePids().has(pid));
      if (anyMissing) this.retryT = setTimeout(() => this.dialAll(), document.hidden ? 30000 : 9000);
    },
    heartbeat() {
      const now = Date.now();
      for (const c of this.conns) {
        if (!c._authed) continue;
        if (now - (c._last || 0) > 50000) { try { c.close(); } catch (e) {} continue; }
        try { c.send({ t: 'ping' }); } catch (e) {}
      }
    },
    attach(c, target) {
      if (!c) return;
      c._target = target; c._out = !!target;
      this.conns.add(c);
      c._authed = false;
      c._nonce = randId(24);
      c.on('open', () => { try { c.send({ t: 'hi', v: APP_VERSION, pid: S.me.pid, nonce: c._nonce }); } catch (e) {} });
      // Process messages strictly in order (the key check is async)
      c._q = Promise.resolve();
      c.on('data', m => { c._q = c._q.then(() => this.onData(c, m)).catch(() => {}); });
      const drop = () => {
        c._closed = true;
        if (!this.conns.has(c)) return;
        this.conns.delete(c);
        if (c._authed && c._pid) { S.seen[c._pid] = Date.now(); save(); }
        this.refreshStatus();
        clearTimeout(this.retryT); this.retryT = setTimeout(() => this.dialAll(), 4000);
      };
      c.on('close', drop);
      c.on('error', drop);
      // Connections that can't prove the key are dropped quickly
      setTimeout(() => { if (!c._authed) { try { c.close(); } catch (e) {} drop(); } }, 20000);
    },
    async onData(c, m) {
      if (!m || typeof m !== 'object' || typeof m.t !== 'string') return;
      try { if (JSON.stringify(m).length > LIMITS.msg) { c.close(); return; } } catch (e) { c.close(); return; }
      if (m.t === 'hi' && !m.pid && m.slot) {
        this.oldPeer = Date.now();
        toast('A racer has an old version — ask them to close and reopen the app');
        try { c.close(); } catch (e) {}
        return;
      }
      if (m.t === 'hi') {
        // Prove we know the key without sending it: HMAC(key, theirNonce|myPid)
        const bad = !isPid(m.pid) || m.pid === S.me.pid || typeof m.nonce !== 'string' || !/^[a-z0-9]{24}$/.test(m.nonce) || c._pid || (c._target && m.pid !== c._target);
        if (bad) { try { c.close(); } catch (e) {} return; }
        c._pid = m.pid;
        const p = S.doc.players[m.pid];
        if ((!p || p.left) && active().length >= MAX_RACERS && !S.leaving) {
          try { c.send({ t: 'full' }); } catch (e) {}
          setTimeout(() => { try { c.close(); } catch (e) {} }, 500);
          return;
        }
        c._answered = true;
        const proof = await hmacHex(S.room.key, `${m.nonce}|${S.me.pid}`);
        try { c.send({ t: 'proof', proof }); } catch (e) {}
        this.sendFirstDoc(c);
        return;
      }
      if (m.t === 'full') {
        if (!others().length) { this.full = true; renderInvite(); this.stop(); }
        return;
      }
      if (m.t === 'proof') {
        if (c._authed || !c._pid) return;
        const expected = await hmacHex(S.room.key, `${c._nonce}|${c._pid}`);
        if (!safeEq(m.proof, expected)) { try { c.close(); } catch (e) {} return; }
        c._authed = true; c._last = Date.now();
        // If two racers dialled each other at once, both keep the channel opened by the smaller id.
        for (const o of [...this.conns]) {
          if (o === c || !o._authed || o._pid !== c._pid) continue;
          const keepC = (S.me.pid < c._pid) === c._out;
          try { (keepC ? o : c).close(); } catch (e) {}
          if (!keepC) return;
        }
        if (!c.open || !this.conns.has(c)) return;
        S.seen[c._pid] = Date.now();
        this.refreshStatus();
        this.sendFirstDoc(c);
        if (nameOf(c._pid)) toast(`${nameOf(c._pid)} is online — synced`);
        return;
      }
      if (!c._authed) return;
      c._last = Date.now();
      S.seen[c._pid] = c._last;
      if (m.t !== 'doc') return;
      const d = sanitizeDoc(m.doc);
      if (!d) return;
      applyIncoming(d);
    },
    // Our doc goes out only after BOTH proofs: we verified them, and we sent ours
    // (the channel is ordered, so they have verified us before the doc arrives).
    sendFirstDoc(c) {
      if (!c._authed || !c._answered || c._sentDoc) return;
      c._sentDoc = true;
      try { c.send({ t: 'doc', doc: S.doc }); } catch (e) {}
      if (S.leaving) setTimeout(eraseLocal, 2500); // our "left" mark has been delivered
    },
    broadcast() {
      for (const c of this.conns) if (c.open && c._authed && c._sentDoc) { try { c.send({ t: 'doc', doc: S.doc }); } catch (e) {} }
    },
  };

  /* ---------------- Mailbox relay over ntfy.sh (end-to-end encrypted) ---------------- */
  const RELAY = 'https://ntfy.sh';
  const CHUNK = 3300; // ntfy keeps a message as text up to 4096 bytes
  function bytesToB64url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  const b64urlToBytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  async function pipeBytes(bytes, stream) { return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer()); }
  const Relay = {
    es: null, topic: '', key: null, status: 'off', errT: 0, flushAt: 0, err: '', gen: 0, lastRecv: 0, lastSent: 0,
    parts: new Map(), seenMsgs: new Set(), flushT: 0, keepT: 0, saveT: 0, busy: false, blockedUntil: 0,
    set(st, err = '') { this.status = st; this.err = err; Sync.paintStatus(); },
    async keys() {
      // Topic name and AES key both come from the secret race key; ntfy only sees ciphertext.
      this.topic = 'sr' + (await sha256hex(`selection-race-topic|${S.room.id}|${S.room.key}`)).slice(0, 40);
      const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`selection-race-relay|${S.room.id}|${S.room.key}`));
      this.key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    },
    async start() {
      this.stop();
      if (!S.me || !S.room || !window.crypto || !crypto.subtle || typeof EventSource !== 'function') return;
      if (!navigator.onLine) { this.set('offline'); return; }
      const gen = ++this.gen;
      try { await this.keys(); } catch (e) { this.set('error', 'Encryption not supported here'); return; }
      if (gen !== this.gen) return;
      const now = Math.floor(Date.now() / 1000);
      const since = S.relay.t ? String(Math.max(S.relay.t - 120, now - 13 * 3600)) : 'all';
      this.set('connecting');
      const es = new EventSource(`${RELAY}/${this.topic}/sse?since=${since}`);
      this.es = es;
      es.onopen = () => { if (this.es !== es) return; clearTimeout(this.errT); this.set('ok'); this.flushSoon(1200); };
      es.onmessage = e => { if (this.es === es) this.onEvent(e.data); };
      // EventSource reconnects by itself; only call it an error if it stays down.
      es.onerror = () => {
        if (this.es !== es) return;
        clearTimeout(this.errT);
        const fail = () => { if (this.es === es && es.readyState !== 1) this.set(navigator.onLine ? 'error' : 'offline', 'Can’t reach the relay right now'); };
        if (es.readyState === 2) fail(); else this.errT = setTimeout(fail, 15000);
      };
      this.flushSoon(2500);
      clearInterval(this.keepT);
      this.keepT = setInterval(() => this.flushSoon(0), 30 * 60 * 1000);
    },
    stop() {
      this.gen++;
      if (this.es) { try { this.es.close(); } catch (e) {} }
      this.es = null;
      clearInterval(this.keepT); clearTimeout(this.flushT); this.flushT = 0; clearTimeout(this.errT);
      this.key = null;
      this.set('off');
    },
    pending() { return Object.keys(S.dirty.t).length + Object.keys(S.dirty.d).length + (S.dirty.p ? 1 : 0); },
    changed() { this.flushSoon(2500); },
    // Schedules a send; never pushes back a send that's already due sooner.
    flushSoon(ms) {
      const at = Date.now() + ms;
      if (this.flushT && this.flushAt <= at) return;
      clearTimeout(this.flushT);
      this.flushAt = at;
      this.flushT = setTimeout(() => { this.flushT = 0; this.flush(); }, ms);
    },
    async seal(obj) {
      let bytes = new TextEncoder().encode(JSON.stringify(obj)), flag = 0;
      if (typeof CompressionStream === 'function') { bytes = await pipeBytes(bytes, new CompressionStream('gzip')); flag = 1; }
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.key, bytes));
      const out = new Uint8Array(13 + ct.length);
      out[0] = flag; out.set(iv, 1); out.set(ct, 13);
      return bytesToB64url(out);
    },
    async open(text) {
      if (text.length > LIMITS.msg * 1.5) throw new Error('too big');
      const all = b64urlToBytes(text);
      let bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(1, 13) }, this.key, all.slice(13)));
      if (all[0] === 1) bytes = await pipeBytes(bytes, new DecompressionStream('gzip'));
      if (bytes.length > LIMITS.msg * 2) throw new Error('too big');
      return JSON.parse(new TextDecoder().decode(bytes));
    },
    async onEvent(data) {
      let o;
      try { o = JSON.parse(data); } catch (e) { return; }
      if (!o || o.event !== 'message' || typeof o.message !== 'string') return;
      if (num(o.time) > S.relay.t) { S.relay.t = num(o.time); clearTimeout(this.saveT); this.saveT = setTimeout(save, 2000); }
      const m = /^SR3\|([a-z0-9]{1,16})\|([a-z0-9]{8,16})\|(\d{1,3})\|(\d{1,3})\|([A-Za-z0-9_-]+)$/.exec(o.message);
      if (!m) return;
      const from = m[1], mid = m[2], i = +m[3], n = +m[4];
      if (from === S.me.pid || this.seenMsgs.has(mid) || n < 1 || n > 300 || i >= n) return;
      let entry = this.parts.get(mid);
      if (!entry) {
        if (this.parts.size > 60) this.parts.delete(this.parts.keys().next().value);
        entry = { n, got: new Array(n), count: 0 };
        this.parts.set(mid, entry);
      }
      if (entry.n !== n || entry.got[i] != null) return;
      entry.got[i] = m[5]; entry.count++;
      if (entry.count < n) return;
      this.parts.delete(mid); this.seenMsgs.add(mid);
      try {
        const payload = await this.open(entry.got.join(''));
        if (!payload || payload.from !== from) return;
        const d = sanitizeDoc(payload.d);
        if (!d) return;
        this.lastRecv = Date.now();
        if (num(o.time) && active().includes(from)) S.seen[from] = Math.max(S.seen[from] || 0, num(o.time) * 1000);
        applyIncoming(d);
      } catch (e) { /* not for us, or corrupted */ }
    },
    // Posts what we changed (or, every few hours, everything we know).
    async flush() {
      if (this.busy || !this.key || !navigator.onLine || !S.me || !S.room) return false;
      if (Date.now() < this.blockedUntil) { this.flushSoon(this.blockedUntil - Date.now() + 1000); return false; }
      const now = Date.now();
      const snap = !S.relay.snap || now - S.relay.snap > 6 * 3600 * 1000;
      if (!snap && !this.pending()) return true;
      this.busy = true;
      const taken = JSON.parse(JSON.stringify(S.dirty));
      try {
        let d = S.doc;
        if (!snap) {
          d = emptyDoc();
          for (const id of Object.keys(taken.t)) if (S.doc.targets[id]) d.targets[id] = S.doc.targets[id];
          const row = S.doc.done[S.me.pid] || {}, out = {};
          for (const id of Object.keys(taken.d)) if (row[id]) out[id] = row[id];
          d.done[S.me.pid] = out;
          if (taken.p && S.doc.players[S.me.pid]) d.players[S.me.pid] = S.doc.players[S.me.pid];
        }
        await this.post(await this.seal({ v: APP_VERSION, from: S.me.pid, k: snap ? 'snap' : 'delta', d }));
        for (const id of Object.keys(taken.t)) delete S.dirty.t[id];
        for (const id of Object.keys(taken.d)) delete S.dirty.d[id];
        if (taken.p) S.dirty.p = false;
        if (snap) S.relay.snap = now;
        this.lastSent = now; this.err = '';
        save();
        if (S.leaving && S.doc.players[S.me.pid] && S.doc.players[S.me.pid].left) setTimeout(eraseLocal, 2000);
        if (this.pending()) this.flushSoon(1500);
        return true;
      } catch (e) {
        if (e && e.status === 429) { this.blockedUntil = Date.now() + 15 * 60 * 1000; this.err = 'Relay is rate-limiting — will retry in a bit'; }
        else this.err = 'Couldn’t send — will retry';
        this.flushSoon(60000);
        return false;
      } finally { this.busy = false; }
    },
    async post(sealed) {
      const mid = randId(10), n = Math.ceil(sealed.length / CHUNK);
      if (n > 300) throw new Error('too big');
      for (let i = 0; i < n; i++) {
        const body = `SR3|${S.me.pid}|${mid}|${i}|${n}|${sealed.slice(i * CHUNK, (i + 1) * CHUNK)}`;
        const res = await fetch(`${RELAY}/${this.topic}`, { method: 'POST', body, cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit' });
        if (!res.ok) { const err = new Error('post failed'); err.status = res.status; throw err; }
        if (i + 1 < n) await new Promise(r => setTimeout(r, 300));
      }
      this.seenMsgs.add(mid);
    },
  };
  function startSync() { Sync.start(); Relay.start(); }
  function stopSync() { Sync.stop(); Relay.stop(); }

  /* ---------------- Toast & confetti ---------------- */
  let toastT = 0;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(() => t.classList.remove('show'), 2800);
  }
  function burst() {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const cv = $('#confetti'), ctx = cv.getContext('2d');
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = innerWidth * dpr; cv.height = innerHeight * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const cs = getComputedStyle(document.body);
    const colors = [cs.getPropertyValue('--me1'), cs.getPropertyValue('--me2'), '#C9A227', cs.getPropertyValue('--ink')].map(c => c.trim() || '#2FB58C');
    const parts = Array.from({ length: 90 }, () => ({
      x: innerWidth / 2, y: innerHeight * 0.45, vx: (Math.random() - 0.5) * 13, vy: -Math.random() * 13 - 4,
      s: 5 + Math.random() * 6, r: Math.random() * 6, vr: (Math.random() - 0.5) * 0.35, c: colors[(Math.random() * colors.length) | 0], life: 1,
    }));
    let frame = 0;
    const tick = () => {
      ctx.clearRect(0, 0, innerWidth, innerHeight);
      parts.forEach(p => {
        p.vy += 0.38; p.vx *= 0.985; p.x += p.vx; p.y += p.vy; p.r += p.vr; p.life -= 0.009;
        ctx.save(); ctx.globalAlpha = Math.max(0, p.life); ctx.translate(p.x, p.y); ctx.rotate(p.r);
        ctx.fillStyle = p.c; ctx.fillRect(-p.s / 2, -p.s / 4, p.s, p.s / 2); ctx.restore();
      });
      if (++frame < 130) requestAnimationFrame(tick); else ctx.clearRect(0, 0, innerWidth, innerHeight);
    };
    tick();
  }

  /* ---------------- Boot ---------------- */
  $('#addBtn').addEventListener('click', openAdd);
  $('#settingsBtn').addEventListener('click', openSettings);
  $('#themeBtn').addEventListener('click', () => setTheme(effectiveTheme() === 'dark' ? 'light' : 'dark'));
  $('#statusPill').addEventListener('click', () => {
    const s = Sync.status;
    if (s !== 'live') Sync.start(); else Sync.dialAll();
    if (Relay.status !== 'ok') Relay.start(); else Relay.flushSoon(0);
    toast(s === 'live' ? 'Live — changes appear instantly for racers who are online'
      : Relay.status === 'ok' ? 'Synced — your changes reach the others even if they open the app later'
      : !navigator.onLine ? 'No internet — everything is saved; it syncs when you’re back online'
      : s === 'nolib' ? 'Live sync unavailable — use the sync code in Settings'
      : 'Trying to connect… other racers need the app open too');
  });
  $('#sheet').addEventListener('click', e => { if (e.target.hasAttribute('data-close')) closeSheet(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#sheet').hidden) closeSheet(); });
  let scrollRaf = 0;
  window.addEventListener('scroll', () => {
    $('.topbar').classList.toggle('scrolled', scrollY > 4);
    if (!scrollRaf) scrollRaf = requestAnimationFrame(() => { scrollRaf = 0; paintWindow(); });
  }, { passive: true });
  let rT = 0, lastW = innerWidth;
  window.addEventListener('resize', () => { clearTimeout(rT); rT = setTimeout(() => { if (innerWidth !== lastW && S.me) { lastW = innerWidth; renderPath({ scroll: 'none' }); } else paintWindow(); }, 150); });
  if (darkQuery.addEventListener) darkQuery.addEventListener('change', () => { if (S.prefs.theme === 'system') { applyTheme(); if (S.me && list().length) renderPath({ scroll: 'none' }); } });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !S.me || !S.room) return;
    if (!Sync.live()) Sync.start();
    if (Relay.status !== 'ok') Relay.start(); else Relay.flushSoon(500);
  });
  window.addEventListener('online', () => { Sync.paintStatus(); if (S.me && S.room) startSync(); });
  window.addEventListener('offline', () => Sync.paintStatus());
  window.addEventListener('hashchange', () => { if (parseJoin()) { handleJoinLink(); render(); if (S.me && S.room) startSync(); } });
  // Another tab changed storage → reload state
  window.addEventListener('storage', e => { if (e.key === STORE) { S = load(); invalidate(); render({ scroll: 'none' }); } });
  // Refresh "last seen" labels every minute
  setInterval(() => { if (S.me && S.room && !$('#app').hidden && $('#sheet').hidden) renderScore(); }, 60000);

  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    const hadController = !!navigator.serviceWorker.controller;
    let reloading = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      // A new version of the app just took over: reload once so old and new code never mix.
      if (!hadController || reloading || !S.me || !$('#sheet').hidden) return;
      reloading = true; location.reload();
    });
    navigator.serviceWorker.register('sw.js').then(r => r.update()).catch(() => {});
  }

  // v1/v2 races stored racers as 'a'/'b' without a join time; keep their old colours.
  if (S.me && S.room) {
    for (const [pid, p] of Object.entries(S.doc.players)) if (!p.joined && (pid === 'a' || pid === 'b')) p.joined = pid === 'a' ? 1 : 2;
    if (!S.doc.players[S.me.pid]) setProfile(S.me.name, '');
    save();
  }
  handleJoinLink();
  if (S.me) requestPersistence();
  render({ instant: true });
  if (S.me && S.room) startSync();
})();
