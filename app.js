/* 초기 화재 대응 소방 로봇 · 전시 방명록 (ES module)
 *
 * 보안 원칙
 *  1. HTML 문자열을 만들지 않는다: innerHTML/outerHTML/insertAdjacentHTML/eval 없음.
 *     화면은 createElement + textContent로만 만들고, CSP의 Trusted Types로 이를 강제한다.
 *  2. 모든 저장·불러오기 데이터는 security.js의 sanitize* 함수를 통과해야 한다.
 *  3. 전역 변수 없음(모듈 스코프). 데이터는 이 기기(IndexedDB)에만 있고 외부로 전송하지 않는다.
 */
import {
  ROLES, PICKS, LIMITS, PIN_LEN, ID_RE, clean, safeSign, sanitizeEntry, sanitizeSettings, sanitizeQuiz,
  sanitizeLock, csvCell, isWeakPin, derivePin, verifyPin, sameStr, newId, lockDuration
} from './security.js';

/* 클릭재킹 방지: 다른 사이트의 iframe 안에서는 동작하지 않음 */
if (window.top !== window.self) {
  document.documentElement.replaceChildren();
  throw new Error('framed');
}

/* Trusted Types: CSP가 허용한 유일한 정책. sw.js 외의 스크립트 URL은 거부 */
const ttPolicy = window.trustedTypes && typeof window.trustedTypes.createPolicy === 'function'
  ? window.trustedTypes.createPolicy('sw', { createScriptURL: u => { if (u === 'sw.js') return u; throw new TypeError('blocked script URL'); } })
  : null;

/* ---------------- constants ---------------- */
const QUIZ = Object.freeze([
  { q: '로봇 정면에 사람이 있으면 어떻게 할까요?', o: ['바로 물을 분사한다', '멈추고 분사하지 않는다', '사람 쪽으로 다가간다'], a: 1,
    e: [['안전 설계의 1순위는 사람이에요. '], ['정면에 사람이 있으면 정지하고 분사하지 않습니다.', 'b']] },
  { q: '카메라에 불이 보였을 때, 언제 "불"로 확정할까요?', o: ['1프레임만 보여도 바로', '점수 70 이상이 5프레임 연속일 때', '연기 센서만 반응해도'], a: 1,
    e: [['한 장면의 오검출로는 펌프가 켜지지 않도록 '], ['점수 70 이상 5프레임 연속', 'b'], ['일 때만 불로 확정해요. (프레임 = 카메라 사진 1장)']] },
  { q: 'AI 판단은 어디에서 이루어질까요?', o: ['인터넷 클라우드 서버', '로봇 안의 NPU', '관리자의 스마트폰'], a: 1,
    e: [['Grove Vision AI V2의 NPU', 'b'], ['에서 직접 판단하는 온디바이스 AI예요. 추론 시간은 약 107 ms / 프레임입니다.']] },
  { q: '의심 신호가 몇 번 연속이면 경고음을 울릴까요?', o: ['1회', '2회', '10회'], a: 1,
    e: [['의심 신호가 2회 연속', 'b'], ['이면 경고음을 울려요.']] },
  { q: '로봇이 한 장면에서 함께 검출하는 3가지는?', o: ['사람 · 불 · 물체', '연기 · 물 · 벽', '자동차 · 동물 · 사람'], a: 0,
    e: [['YOLOv8n 기반 모델이 '], ['사람 · 불 · 물체', 'b'], [' 3개 클래스를 한 장면에서 함께 검출해요.']] }
].map(q => Object.freeze(q)));
const ADMIN_TIMEOUT = 180;
const LOCK_AFTER = 5;
const DEFAULTS = Object.freeze({ pinHash: null, idle: 120, showSign: false });

/* ---------------- safe DOM builder ---------------- */
const SVG_NS = 'http://www.w3.org/2000/svg';
const ALLOWED_ATTR = /^(class|id|type|role|title|alt|src|width|height|viewBox|d|aria-[a-z]+|data-[a-z-]+|disabled|hidden|fill|stroke|stroke-width|stroke-linecap|stroke-linejoin|x|y|rx)$/;
function setAttrs(el, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'text') { el.textContent = String(v); continue; }
    if (k === 'css') { for (const [p, val] of Object.entries(v)) el.style.setProperty(p, String(val)); continue; }
    if (!ALLOWED_ATTR.test(k)) throw new Error('attribute not allowed: ' + k);   // on*, style, href 등 차단
    if (k === 'src' && v !== 'robot.png' && !safeSign(v)) continue;               // 허용된 이미지만
    el.setAttribute(k, v === true ? '' : String(v));
  }
}
function appendKids(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : String(k));                                  // 문자열은 항상 텍스트 노드
  }
}
function h(tag, attrs, ...kids) { const el = document.createElement(tag); setAttrs(el, attrs); appendKids(el, kids); return el; }
function s(tag, attrs, ...kids) { const el = document.createElementNS(SVG_NS, tag); setAttrs(el, attrs); appendKids(el, kids); return el; }
function fill(el, ...kids) { el.replaceChildren(); appendKids(el, kids); }
const rich = segs => segs.map(([t, tag]) => tag ? h(tag, { text: t }) : t);
const starIcon = () => s('svg', { viewBox: '0 0 24 24' }, s('path', { d: 'M12 2.8l2.85 5.78 6.38.93-4.62 4.5 1.09 6.35L12 17.36l-5.7 3 1.09-6.35-4.62-4.5 6.38-.93z' }));

/* ---------------- storage ---------------- */
const DB = (() => {
  let dbp = null;
  const open = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open('capstone-guestbook', 1);
    r.onupgradeneeded = () => { const d = r.result; d.createObjectStore('entries', { keyPath: 'id' }); d.createObjectStore('meta'); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (store, mode, fn) => {
    const d = await open();
    return new Promise((res, rej) => {
      const t = d.transaction(store, mode), rq = fn(t.objectStore(store)); let out;
      if (rq) rq.onsuccess = () => { out = rq.result; };
      t.oncomplete = () => res(out); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    });
  };
  return Object.freeze({
    all: () => tx('entries', 'readonly', st => st.getAll()),
    put: e => tx('entries', 'readwrite', st => st.put(e)),
    del: id => tx('entries', 'readwrite', st => st.delete(id)),
    clear: () => tx('entries', 'readwrite', st => st.clear()),
    get: k => tx('meta', 'readonly', st => st.get(k)),
    set: (k, v) => tx('meta', 'readwrite', st => st.put(v, k)),
  });
})();

/* ---------------- state & helpers ---------------- */
const S = { entries: [], settings: { ...DEFAULTS }, quizStats: { plays: 0, total: 0 }, lock: { fails: 0, until: 0 }, view: 'home', filter: '전체', admin: false };
const $ = id => document.getElementById(id);
const pad2 = n => String(n).padStart(2, '0');
const fmtTime = ts => { const d = new Date(ts); return `${d.getMonth() + 1}/${d.getDate()} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`; };
const starStr = n => n ? '★'.repeat(n) + '☆'.repeat(5 - n) : '';
const showSignPublic = () => S.admin || S.settings.showSign;
const whoText = e => `${e.role ? e.role + ' · ' : ''}${e.name || '익명의 방문자'}`;
let toastT;
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('on'), 2400); }
function saveSettings() { return DB.set('settings', { ...S.settings }).catch(() => {}); }

/* ---------------- navigation ---------------- */
function go(v) {
  if (v === 'admin' && !S.admin) return;
  const next = $('v-' + v);
  if (!next || !next.classList.contains('view')) return;
  const cur = document.querySelector('.view.on');
  if (cur !== next) {
    if (cur) cur.classList.remove('show', 'on');
    next.classList.add('on'); next.scrollTop = 0;
    requestAnimationFrame(() => next.classList.add('show'));
  }
  S.view = v;
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === v));
  if (v === 'wall') renderWall();
  if (v === 'quiz' && !quiz.active) renderQuizIntro();
  if (v === 'admin') renderAdmin();
  if (v === 'write') { updateSigNote(); setTimeout(() => sig.resize(), 30); }
}
const VIEWS = new Set(['home', 'about', 'write', 'wall', 'quiz', 'admin']);
const ACTIONS = Object.freeze({
  hideInstall: () => hideInstall(), clearSig: () => sig.clear(), submit: () => submitEntry(), resetForm: () => confirmReset(),
  openShow: () => openShow(), closeShow: () => closeShow(), thanksTo: el => closeThanks(el.dataset.to),
  closePin: () => closePin(), exitAdmin: () => exitAdmin(), exportCSV: () => exportCSV(), exportJSON: () => exportJSON(),
  pickImport: () => { if (S.admin) $('importFile').click(); }, changePin: () => changePin(), wipeAll: () => wipeAll(),
  startQuiz: () => startQuiz(), delEntry: el => delEntry(el.dataset.id)
});
document.addEventListener('click', e => {
  const a = e.target.closest('[data-act]');
  if (a && Object.prototype.hasOwnProperty.call(ACTIONS, a.dataset.act)) { e.stopPropagation(); ACTIONS[a.dataset.act](a); return; }
  const g = e.target.closest('[data-go]');
  if (g && VIEWS.has(g.dataset.go)) go(g.dataset.go);
});

/* about: jump chips */
const aboutView = $('v-about');
document.querySelectorAll('#jump button').forEach(b => b.addEventListener('click', () => {
  const t = $(b.dataset.to); if (t) aboutView.scrollTo({ top: t.offsetTop - 64, behavior: 'smooth' });
}));
aboutView.addEventListener('scroll', () => {
  let curId = 's-bg';
  document.querySelectorAll('#v-about .sec').forEach(sec => { if (sec.offsetTop - 120 <= aboutView.scrollTop) curId = sec.id; });
  document.querySelectorAll('#jump button').forEach(b => {
    const on = b.dataset.to === curId;
    if (on && !b.classList.contains('on')) { const bar = $('jump'); bar.scrollTo({ left: b.offsetLeft - (bar.clientWidth - b.offsetWidth) / 2, behavior: 'smooth' }); }   // 칩 막대만 가로로 이동 (본문 스크롤을 끊지 않게)
    b.classList.toggle('on', on);
  });
}, { passive: true });

/* ---------------- write form ---------------- */
const form = { role: '', picks: new Set(), stars: 0 };
function renderChips() {
  fill($('roleChips'), ROLES.map((r, i) => h('button', { class: 'chip' + (form.role === r ? ' on' : ''), 'data-r': i, text: r })));
  fill($('pickChips'), PICKS.map((p, i) => h('button', { class: 'chip' + (form.picks.has(p) ? ' on' : ''), 'data-p': i, text: p })));
  fill($('stars'), [1, 2, 3, 4, 5].map(n => h('button', { 'data-s': n, class: n <= form.stars ? 'on' : null, 'aria-label': `${n}점` }, starIcon())));
}
$('roleChips').addEventListener('click', e => { const b = e.target.closest('[data-r]'); if (!b) return; const r = ROLES[+b.dataset.r]; if (!r) return; form.role = form.role === r ? '' : r; renderChips(); });
$('pickChips').addEventListener('click', e => { const b = e.target.closest('[data-p]'); if (!b) return; const p = PICKS[+b.dataset.p]; if (!p) return; form.picks.has(p) ? form.picks.delete(p) : form.picks.add(p); renderChips(); });
$('stars').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (!b) return; const n = +b.dataset.s; if (!(n >= 1 && n <= 5)) return; form.stars = form.stars === n ? 0 : n; renderChips(); });
$('fMsg').addEventListener('input', e => { $('msgLen').textContent = String(e.target.value.length); });
$('fConsent').addEventListener('change', () => $('consentBox').classList.remove('need'));
function updateSigNote() { $('sigNote').textContent = S.settings.showSign ? '선택 · 방명록 화면에 함께 표시돼요' : '선택 · 공개 화면엔 표시되지 않아요'; }

/* signature pad */
const sig = (() => {
  const c = $('sig'), g = c.getContext('2d'); let drawing = false, last = null, dirty = false, strokes = [];
  const MAX_POINTS = 6000;
  function resize() {
    const r = c.getBoundingClientRect(); if (!r.width) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 3);
    c.width = Math.round(r.width * dpr); c.height = Math.round(r.height * dpr);
    g.setTransform(dpr, 0, 0, dpr, 0, 0); redraw();
  }
  function style(ctx) { ctx.lineCap = 'round'; ctx.lineJoin = 'round'; ctx.strokeStyle = '#0F1B3D'; ctx.lineWidth = 2.6; }
  function paint(ctx) { for (const st of strokes) { ctx.beginPath(); st.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)); if (st.length === 1) ctx.lineTo(st[0].x + .1, st[0].y); ctx.stroke(); } }
  function redraw() { g.clearRect(0, 0, c.width, c.height); style(g); paint(g); }
  const pt = e => { const r = c.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  const count = () => strokes.reduce((n, st) => n + st.length, 0);
  c.addEventListener('pointerdown', e => {
    e.preventDefault(); if (count() > MAX_POINTS) return;
    c.setPointerCapture(e.pointerId); drawing = true; last = pt(e); strokes.push([last]); dirty = true; $('sigHint').hidden = true;
    style(g); g.beginPath(); g.moveTo(last.x, last.y); g.lineTo(last.x + .1, last.y); g.stroke();
  });
  c.addEventListener('pointermove', e => {
    if (!drawing) return; e.preventDefault(); if (count() > MAX_POINTS) { drawing = false; return; }
    const p = pt(e); strokes[strokes.length - 1].push(p); style(g); g.beginPath(); g.moveTo(last.x, last.y); g.lineTo(p.x, p.y); g.stroke(); last = p;
  });
  const end = () => { drawing = false; };
  c.addEventListener('pointerup', end); c.addEventListener('pointercancel', end);
  c.addEventListener('touchmove', e => e.preventDefault(), { passive: false });
  window.addEventListener('resize', () => { if (S.view === 'write') resize(); });
  return Object.freeze({
    resize, get dirty() { return dirty; },
    clear() { strokes = []; dirty = false; redraw(); $('sigHint').hidden = false; },
    toDataURL() {
      if (!dirty) return null;
      let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
      strokes.flat().forEach(p => { x0 = Math.min(x0, p.x); y0 = Math.min(y0, p.y); x1 = Math.max(x1, p.x); y1 = Math.max(y1, p.y); });
      const pd = 8; x0 -= pd; y0 -= pd; x1 += pd; y1 += pd;
      const w = x1 - x0, hh = y1 - y0, sc = Math.min(2, 520 / w, 220 / hh);
      const o = document.createElement('canvas'); o.width = Math.max(1, Math.round(w * sc)); o.height = Math.max(1, Math.round(hh * sc));
      const og = o.getContext('2d'); og.scale(sc, sc); og.translate(-x0, -y0); style(og); paint(og);
      return o.toDataURL('image/png');
    }
  });
})();

function formDirty() { return !!(form.role || form.picks.size || form.stars || $('fName').value.trim() || $('fMsg').value.trim() || $('fQ').value.trim() || sig.dirty); }
function resetForm() {
  form.role = ''; form.picks.clear(); form.stars = 0;
  $('fName').value = ''; $('fMsg').value = ''; $('fQ').value = ''; $('msgLen').textContent = '0';
  $('fConsent').checked = false; $('consentBox').classList.remove('need');
  sig.clear(); renderChips();
}
function confirmReset() { if (!formDirty() || confirm('작성한 내용을 모두 지울까요?')) { resetForm(); $('v-write').scrollTo({ top: 0, behavior: 'smooth' }); } }

let saving = false, lastSubmit = 0;
async function submitEntry() {
  if (saving) return;
  if (Date.now() - lastSubmit < 3000) return toast('잠시 후 다시 시도해 주세요');
  const msg = clean($('fMsg').value, LIMITS.msg);
  const name = clean($('fName').value, LIMITS.name);
  if (!msg && !sig.dirty) { toast('한마디나 서명 중 하나는 남겨 주세요'); $('fMsg').focus(); return; }
  const consent = $('fConsent').checked;
  if ((name || sig.dirty) && !consent) {
    $('consentBox').classList.add('need');
    $('consentBox').scrollIntoView({ behavior: 'smooth', block: 'center' });
    toast('이름이나 서명을 남기려면 개인정보 안내에 동의해 주세요');
    return;
  }
  saving = true; $('submitBtn').disabled = true;
  try {
    const e = sanitizeEntry({
      id: newId(), no: S.entries.reduce((m, x) => Math.max(m, x.no || 0), 0) + 1, ts: Date.now(),
      role: form.role, name, picks: [...form.picks], stars: form.stars,
      msg, question: clean($('fQ').value, LIMITS.question), sign: sig.toDataURL(), consent: consent && !!(name || sig.dirty)
    });
    if (!e) throw new Error('invalid entry');
    await DB.put(e);
    S.entries.unshift(e); lastSubmit = Date.now();
    if (document.activeElement) document.activeElement.blur();
    resetForm(); refreshCounts();
    showThanks(e);
  } catch (err) {
    toast('저장하지 못했어요. 다시 시도해 주세요.');
  } finally { saving = false; $('submitBtn').disabled = false; }
}

/* overlays */
let thxTimer;
function openOv(el) { el.classList.add('on'); requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('show'))); }
function closeOv(el) { el.classList.remove('show'); setTimeout(() => el.classList.remove('on'), 250); }
function showThanks(e) {
  $('thxTitle').textContent = e.name ? `${e.name} 님, 감사합니다!` : '감사합니다!';
  $('thxNth').textContent = `${e.no}번째 방명록이에요`;
  openOv($('thanks'));
  let n = 8; $('thxCd').textContent = `${n}초 후 홈으로 돌아가요`;
  clearInterval(thxTimer);
  thxTimer = setInterval(() => { n--; if (n <= 0) closeThanks('home'); else $('thxCd').textContent = `${n}초 후 홈으로 돌아가요`; }, 1000);
}
function closeThanks(to) { clearInterval(thxTimer); closeOv($('thanks')); go(to === 'wall' || to === 'write' ? to : 'home'); }

/* ---------------- wall ---------------- */
function entryEl(e) {
  const sg = safeSign(e.sign);
  return h('article', { class: 'card entry' },
    h('div', { class: 'h' },
      e.role && h('span', { class: 'badge', text: e.role }),
      h('span', { class: 'nm', text: e.name || '익명의 방문자' }),
      e.stars ? h('span', { class: 'st', text: starStr(e.stars) }) : null),
    e.msg && h('p', { class: 'm', text: e.msg }),
    e.picks.length ? h('div', { class: 'pk' }, e.picks.map(p => h('span', { text: '#' + p }))) : null,
    e.question && h('div', { class: 'qq' }, h('b', { text: 'Q.' }), ' ' + e.question),
    sg ? (showSignPublic() ? h('img', { class: 'sg', src: sg, alt: '서명' }) : h('div', { class: 'sg-hidden', text: '✍︎ 서명을 남겼어요' })) : null,
    h('div', { class: 'f' }, h('span', { text: `No.${e.no} · ${fmtTime(e.ts)}` }), h('button', { class: 'del', 'data-act': 'delEntry', 'data-id': e.id, text: '삭제' })));
}
let filterList = ['전체'];
function renderWall() {
  const counts = {}; S.entries.forEach(e => { if (e.role) counts[e.role] = (counts[e.role] || 0) + 1; });
  filterList = ['전체', ...ROLES.filter(r => counts[r])];
  if (!filterList.includes(S.filter)) S.filter = '전체';
  fill($('filters'), filterList.map((f, i) => h('button', { class: 'chip' + (S.filter === f ? ' on' : ''), 'data-f': i, text: `${f} ${f === '전체' ? S.entries.length : counts[f]}` })));
  const list = S.filter === '전체' ? S.entries : S.entries.filter(e => e.role === S.filter);
  $('wallCount').textContent = String(S.entries.length);
  fill($('entries'), list.length ? list.map(entryEl)
    : h('div', { class: 'empty' }, '아직 방명록이 없어요.', h('button', { class: 'btn primary sm', 'data-go': 'write', text: '첫 방명록 남기기' })));
}
$('filters').addEventListener('click', e => { const b = e.target.closest('[data-f]'); if (!b) return; S.filter = filterList[+b.dataset.f] || '전체'; renderWall(); });
async function delEntry(id) {
  if (!S.admin || typeof id !== 'string' || !ID_RE.test(id)) return;
  if (!confirm('이 방명록을 삭제할까요? 되돌릴 수 없어요.')) return;
  await DB.del(id); S.entries = S.entries.filter(x => x.id !== id);
  renderWall(); refreshCounts(); toast('삭제했어요');
}

/* 전시 모드 */
let showTimer, showIdx = 0;
function renderShowItem() {
  const body = $('showBody'); const list = S.entries.filter(e => e.msg || (S.settings.showSign && e.sign));
  $('showCount').textContent = String(S.entries.length);
  if (!list.length) { fill(body, h('div', { class: 'msg', text: '첫 번째 방명록의 주인공이 되어 주세요.' }), h('div', { class: 'who', text: '화면을 눌러 바로 남길 수 있어요.' })); return; }
  const e = list[showIdx % list.length];
  const sg = S.settings.showSign ? safeSign(e.sign) : null;
  body.classList.add('fading');
  setTimeout(() => {
    fill(body, e.msg && h('div', { class: 'msg', text: `“${e.msg}”` }), sg && h('img', { src: sg, alt: '' }),
      h('div', { class: 'who', text: whoText(e) + (e.stars ? ' · ' + starStr(e.stars) : '') }));
    body.classList.remove('fading');
  }, 450);
}
function openShow() {
  if (S.admin) exitAdmin(true);
  showIdx = 0; renderShowItem(); openOv($('show')); clearInterval(showTimer); showTimer = setInterval(() => { showIdx++; renderShowItem(); }, 6000);
}
function closeShow() { clearInterval(showTimer); closeOv($('show')); go('write'); }

/* ---------------- home ---------------- */
let latestIdx = 0;
function renderLatest() {
  const box = $('latestBody'); const list = S.entries.filter(e => e.msg).slice(0, 10);
  if (!list.length) { fill(box, h('p', { class: 'q empty-q', text: '아직 방명록이 없어요. 첫 번째로 남겨 주세요!' })); return; }
  const e = list[latestIdx % list.length];
  box.classList.add('fading');
  setTimeout(() => {
    fill(box, h('p', { class: 'q', text: `“${e.msg}”` }), h('div', { class: 'who', text: `${whoText(e)} · ${fmtTime(e.ts)}` }));
    box.classList.remove('fading');
  }, 380);
}
function refreshCounts() {
  $('homeCount').textContent = String(S.entries.length);
  latestIdx = 0; renderLatest();
  if (S.view === 'admin') renderAdmin();
}
setInterval(() => { if (S.view === 'home' && S.entries.filter(e => e.msg).length > 1) { latestIdx++; renderLatest(); } }, 5500);

const standalone = window.navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
let hideTipSaved = false; try { hideTipSaved = localStorage.getItem('hideInstall') === '1'; } catch (e) { }
if (isIOS && !standalone && !hideTipSaved) $('installTip').classList.add('on');
function hideInstall() { $('installTip').classList.remove('on'); try { localStorage.setItem('hideInstall', '1'); } catch (e) { } }

/* ---------------- quiz ---------------- */
const quiz = { active: false, i: 0, score: 0 };
function renderQuizIntro() {
  quiz.active = false;
  fill($('quizWrap'),
    h('span', { class: 'label', text: '1분 퀴즈' }),
    h('h2', null, '소방 로봇,', h('br'), '얼마나 알고 계세요?'),
    h('p', { class: 'sub', text: `발표 내용으로 만든 ${QUIZ.length}문제예요. 로봇을 둘러보면서 풀어 보세요.` }),
    h('div', { class: 'robot-stage xs quiz' }, h('img', { src: 'robot.png', alt: '' })),
    h('button', { class: 'btn primary', 'data-act': 'startQuiz', text: '시작하기' }),
    S.quizStats.plays ? h('p', { class: 'src center', text: `지금까지 ${S.quizStats.plays}명이 참여했어요` }) : null);
}
function startQuiz() { quiz.active = true; quiz.i = 0; quiz.score = 0; renderQuestion(); }
function renderQuestion() {
  const q = QUIZ[quiz.i];
  const bar = h('i', { css: { width: `${quiz.i / QUIZ.length * 100}%` } });
  const explain = h('div', { class: 'explain' });
  const next = h('button', { class: 'btn primary mt14', hidden: true, text: quiz.i + 1 < QUIZ.length ? '다음 문제' : '결과 보기' });
  const opts = q.o.map((o, k) => h('button', { class: 'opt', 'data-k': k, text: o }));
  fill($('quizWrap'),
    h('span', { class: 'label', text: `문제 ${quiz.i + 1} / ${QUIZ.length}` }),
    h('div', { class: 'qbar' }, bar),
    h('p', { class: 'qtext', text: q.q }),
    h('div', { class: 'opts' }, opts), explain, next);
  $('v-quiz').scrollTop = 0;
  requestAnimationFrame(() => bar.style.setProperty('width', `${(quiz.i + 1) / QUIZ.length * 100}%`));
  opts.forEach((b, k) => b.addEventListener('click', () => {
    const ok = k === q.a;
    if (ok) quiz.score++;
    opts.forEach((x, j) => { x.disabled = true; if (j === q.a) x.classList.add('right'); else if (j === k) x.classList.add('wrong'); });
    fill(explain, h('b', { text: ok ? '정답이에요!' : '아쉬워요.' }), ' ', rich(q.e));
    explain.classList.add('on');
    next.hidden = false;
    next.addEventListener('click', () => { quiz.i++; quiz.i < QUIZ.length ? renderQuestion() : finishQuiz(); }, { once: true });
  }, { once: true }));
}
function finishQuiz() {
  quiz.active = false;
  S.quizStats.plays++; S.quizStats.total += quiz.score;
  DB.set('quiz', { ...S.quizStats }).catch(() => {});
  const msg = quiz.score === QUIZ.length ? '만점! 저희 팀원 하셔도 되겠어요.' : quiz.score >= 3 ? '훌륭해요! 로봇을 잘 이해하셨어요.' : '로봇 소개를 둘러보면 금방 만점이에요.';
  fill($('quizWrap'),
    h('span', { class: 'label', text: '결과' }),
    h('div', { class: 'score' }, String(quiz.score), h('small', { text: ` / ${QUIZ.length}` })),
    h('p', { class: 'sub result-msg', text: msg }),
    h('button', { class: 'btn primary', 'data-go': 'write', text: '방명록에 한마디 남기기' }),
    h('div', { class: 'row mt10' }, h('button', { class: 'btn ghost sm', 'data-act': 'startQuiz', text: '다시 풀기' }), h('button', { class: 'btn ghost sm', 'data-go': 'about', text: '로봇 소개 보기' })));
}

/* ---------------- admin / PIN ---------------- */
let secretTaps = 0, secretT;
$('secret').addEventListener('click', () => {
  secretTaps++; clearTimeout(secretT); secretT = setTimeout(() => { secretTaps = 0; }, 2500);
  if (secretTaps < 5) return;
  secretTaps = 0;
  askPin(S.settings.pinHash ? 'check' : 'setup', ok => { if (ok) enterAdmin(); });
});
function enterAdmin() { S.admin = true; document.body.classList.add('admin'); go('admin'); armAdminTimer(); }
function exitAdmin(silent) {
  S.admin = false; document.body.classList.remove('admin'); clearTimeout(adminT);
  if (!silent) { go('home'); toast('관리자 모드를 잠갔어요'); }
}
let adminT;
function armAdminTimer() { clearTimeout(adminT); if (S.admin) adminT = setTimeout(() => { if (S.admin) exitAdmin(); }, ADMIN_TIMEOUT * 1000); }

const pinUI = { buf: '', cb: null, mode: 'check', first: '', busy: false, lockTick: null };
function renderPad() {
  fill($('pad'), ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', '⌫'].map(k => k ? h('button', { 'data-k': k, 'aria-label': k === '⌫' ? '지우기' : k, text: k }) : h('span')));
}
function drawDots() { [...$('pinDots').children].forEach((d, i) => d.classList.toggle('f', i < pinUI.buf.length)); }
function setPinText(title, sub) { $('pinTitle').textContent = title; $('pinSub').textContent = sub; }
function askPin(mode, cb) {
  Object.assign(pinUI, { buf: '', cb, mode, first: '', busy: false });
  $('pinMsg').textContent = '';
  if (mode === 'setup') setPinText('관리자 비밀번호 만들기', `처음 한 번만 설정해요 · 숫자 ${PIN_LEN}자리`);
  else if (mode === 'new') setPinText('새 비밀번호', `숫자 ${PIN_LEN}자리`);
  else setPinText('관리자 비밀번호', `숫자 ${PIN_LEN}자리`);
  drawDots(); openOv($('pin')); updateLock();
}
function finishPin(ok) { clearInterval(pinUI.lockTick); const cb = pinUI.cb; pinUI.cb = null; pinUI.buf = ''; pinUI.first = ''; closeOv($('pin')); if (cb) cb(ok); }
function closePin() { finishPin(false); }
function pinError(msg) {
  $('pinDots').classList.add('err'); setTimeout(() => $('pinDots').classList.remove('err'), 400);
  pinUI.buf = ''; drawDots(); $('pinMsg').textContent = msg;
}
function updateLock() {
  clearInterval(pinUI.lockTick);
  const tick = () => {
    const left = Math.ceil((S.lock.until - Date.now()) / 1000);
    const locked = pinUI.mode === 'check' && left > 0;
    $('pad').querySelectorAll('button').forEach(b => { b.disabled = locked; });
    if (locked) $('pinMsg').textContent = `너무 많이 틀렸어요. ${left}초 후 다시 시도하세요`;
    else { if (/초 후 다시/.test($('pinMsg').textContent)) $('pinMsg').textContent = ''; clearInterval(pinUI.lockTick); }
  };
  tick(); pinUI.lockTick = setInterval(tick, 500);
}
$('pad').addEventListener('click', async e => {
  const b = e.target.closest('[data-k]'); if (!b || b.disabled || pinUI.busy) return; const k = b.dataset.k;
  if (k === '⌫') pinUI.buf = pinUI.buf.slice(0, -1); else if (/^\d$/.test(k) && pinUI.buf.length < PIN_LEN) pinUI.buf += k;
  drawDots();
  if (pinUI.buf.length < PIN_LEN) return;
  pinUI.busy = true;
  try {
    if (pinUI.mode === 'check') {
      if (Date.now() < S.lock.until) return;
      if (await verifyPin(pinUI.buf, S.settings.pinHash)) { S.lock = { fails: 0, until: 0 }; DB.set('lock', { ...S.lock }).catch(() => {}); finishPin(true); }
      else {
        S.lock.fails++;
        S.lock.until = S.lock.fails >= LOCK_AFTER ? Date.now() + lockDuration(S.lock.fails, LOCK_AFTER) : 0;
        DB.set('lock', { ...S.lock }).catch(() => {});
        pinError(`비밀번호가 달라요 (${S.lock.fails}회)`); updateLock();
      }
    } else if (pinUI.mode === 'setup' || pinUI.mode === 'new') {
      if (isWeakPin(pinUI.buf)) { pinError('같은 숫자나 연속된 숫자는 쓸 수 없어요'); return; }
      pinUI.first = pinUI.buf; pinUI.buf = ''; pinUI.mode = pinUI.mode === 'setup' ? 'setup2' : 'new2';
      setPinText('한 번 더 입력', '확인을 위해 같은 번호를 입력하세요'); $('pinMsg').textContent = ''; drawDots();
    } else if (pinUI.mode === 'setup2' || pinUI.mode === 'new2') {
      if (!sameStr(pinUI.buf, pinUI.first)) { pinUI.mode = pinUI.mode === 'setup2' ? 'setup' : 'new'; setPinText('다시 설정', `두 번 입력한 번호가 달랐어요 · 숫자 ${PIN_LEN}자리`); pinError(''); return; }
      S.settings.pinHash = await derivePin(pinUI.buf); await saveSettings();
      S.lock = { fails: 0, until: 0 }; DB.set('lock', { ...S.lock }).catch(() => {});
      toast('관리자 비밀번호를 저장했어요'); finishPin(true);
    }
  } finally { pinUI.busy = false; }
});
function changePin() { if (S.admin) askPin('new', () => armAdminTimer()); }

$('setIdle').addEventListener('change', e => { if (!S.admin) return; const v = +e.target.value; if (![0, 60, 120, 300].includes(v)) return; S.settings.idle = v; saveSettings(); resetIdle(); toast('저장했어요'); });
$('setSign').addEventListener('change', e => { if (!S.admin) { e.target.checked = S.settings.showSign; return; } S.settings.showSign = e.target.checked; saveSettings(); updateSigNote(); toast(e.target.checked ? '공개 화면에 서명을 표시해요' : '서명을 공개 화면에서 숨겼어요'); });

function bars(el, obj, order) {
  const keys = (order || Object.keys(obj)).filter(k => obj[k]);
  const max = Math.max(1, ...keys.map(k => obj[k]));
  fill($(el), keys.length
    ? keys.map(k => h('div', { class: 'b' }, h('span', { text: k }), h('i', { css: { width: `${(obj[k] / max * 100).toFixed(1)}%` } }), h('em', { text: String(obj[k]) })))
    : h('span', { class: 'muted fs13', text: '아직 데이터가 없어요' }));
}
function renderAdmin() {
  if (!S.admin) return;
  const E = S.entries;
  $('aTotal').textContent = String(E.length);
  const rated = E.filter(e => e.stars); $('aAvg').textContent = rated.length ? (rated.reduce((a, e) => a + e.stars, 0) / rated.length).toFixed(1) : '-';
  $('aQuiz').textContent = String(S.quizStats.plays);
  const roles = Object.create(null); E.forEach(e => { const r = e.role || '미선택'; roles[r] = (roles[r] || 0) + 1; });
  bars('aRoles', roles, [...ROLES, '미선택']);
  const picks = Object.create(null); E.forEach(e => e.picks.forEach(p => { picks[p] = (picks[p] || 0) + 1; }));
  bars('aPicks', picks, [...PICKS].sort((a, b) => (picks[b] || 0) - (picks[a] || 0)));
  const hours = Object.create(null); E.forEach(e => { const k = new Date(e.ts).getHours() + '시'; hours[k] = (hours[k] || 0) + 1; });
  bars('aHours', hours, Object.keys(hours).sort((a, b) => parseInt(a, 10) - parseInt(b, 10)));
  const qs = E.filter(e => e.question);
  fill($('aQs'), qs.length
    ? qs.map(e => h('p', null, h('b', { text: 'Q.' }), ' ' + e.question + ' ', h('span', { class: 'muted', text: `(${e.name || '익명'}${e.role ? ', ' + e.role : ''})` })))
    : h('span', { class: 'muted', text: '아직 질문이 없어요' }));
  $('setIdle').value = String(S.settings.idle);
  $('setSign').checked = !!S.settings.showSign;
}

/* export / import (관리자만) */
async function shareOrDownload(blob, filename) {
  const file = new File([blob], filename, { type: blob.type });
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    try { await navigator.share({ files: [file], title: filename }); return; }
    catch (e) { if (e.name === 'AbortError') return; }
  }
  const url = URL.createObjectURL(blob), a = document.createElement('a');
  a.href = url; a.download = filename; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
const stamp = () => { const d = new Date(); return `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}_${pad2(d.getHours())}${pad2(d.getMinutes())}`; };
function exportCSV() {
  if (!S.admin) return;
  if (!S.entries.length) return toast('내보낼 방명록이 없어요');
  const rows = [['번호', '작성 시각', '구분', '이름', '응원 점수', '인상 깊었던 부분', '한마디', '질문', '서명', '개인정보 동의']];
  [...S.entries].sort((a, b) => a.no - b.no).forEach(e => {
    const d = new Date(e.ts);
    rows.push([e.no, `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`,
      e.role, e.name, e.stars || '', e.picks.join(', '), e.msg, e.question, e.sign ? 'O' : '', e.consent ? 'O' : '']);
  });
  const csv = '\uFEFF' + rows.map(r => r.map(csvCell).join(',')).join('\r\n');
  shareOrDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `방명록_${stamp()}.csv`);
  armAdminTimer();
}
function exportJSON() {
  if (!S.admin) return;
  const data = { app: 'capstone-guestbook', version: 3, exportedAt: new Date().toISOString(), quiz: { ...S.quizStats }, entries: S.entries };
  shareOrDownload(new Blob([JSON.stringify(data)], { type: 'application/json' }), `방명록_백업_${stamp()}.json`);
  armAdminTimer();
}
$('importFile').addEventListener('change', async e => {
  const input = e.target, f = input.files && input.files[0]; input.value = '';
  if (!f || !S.admin) return;
  if (f.size > LIMITS.importBytes) return toast('파일이 너무 커요 (최대 30MB)');
  try {
    const data = JSON.parse(await f.text());
    const list = Array.isArray(data) ? data : (data && typeof data === 'object' && Array.isArray(data.entries) ? data.entries : null);
    if (!list) throw new Error('format');
    const have = new Set(S.entries.map(x => x.id)); let added = 0, skipped = 0;
    for (const raw of list.slice(0, LIMITS.importEntries)) {
      const x = sanitizeEntry(raw);
      if (!x || have.has(x.id)) { skipped++; continue; }
      await DB.put(x); have.add(x.id); added++;
    }
    S.entries = (await DB.all()).map(sanitizeEntry).filter(Boolean).sort((a, b) => b.ts - a.ts);
    refreshCounts(); renderAdmin(); toast(`${added}개를 불러왔어요${skipped ? ` (${skipped}개 건너뜀)` : ''}`);
  } catch (err) { toast('백업 파일을 읽지 못했어요'); }
  armAdminTimer();
});
async function wipeAll() {
  if (!S.admin) return;
  if (!S.entries.length) return toast('삭제할 방명록이 없어요');
  if (!confirm(`방명록 ${S.entries.length}개를 모두 삭제할까요?\n먼저 백업을 내보내 두는 걸 권해요.`)) return;
  if (prompt('정말 삭제하려면 "삭제"라고 입력하세요') !== '삭제') return toast('취소했어요');
  await DB.clear(); S.entries = []; refreshCounts(); renderAdmin(); toast('모두 삭제했어요');
}

/* ---------------- idle → home ---------------- */
let idleT;
function resetIdle() {
  if (S.admin) armAdminTimer();
  clearTimeout(idleT);
  if (!S.settings.idle) return;
  idleT = setTimeout(() => {
    if ($('show').classList.contains('on')) return resetIdle();
    if (S.view === 'home' && !formDirty() && !S.admin) return resetIdle();
    if ($('pin').classList.contains('on')) closePin();
    if ($('thanks').classList.contains('on')) { clearInterval(thxTimer); closeOv($('thanks')); }
    if (document.activeElement) document.activeElement.blur();
    resetForm(); quiz.active = false;
    if (S.admin) exitAdmin(true);
    go('home'); resetIdle();
  }, S.settings.idle * 1000);
}
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => document.addEventListener(ev, resetIdle, { capture: true, passive: true }));
document.addEventListener('visibilitychange', () => { if (document.hidden && S.admin) exitAdmin(true); });

/* ---------------- boot ---------------- */
(async function boot() {
  renderChips(); renderPad();
  try {
    const [entries, settings, qs, lock] = await Promise.all([DB.all(), DB.get('settings'), DB.get('quiz'), DB.get('lock')]);
    S.entries = (Array.isArray(entries) ? entries : []).map(sanitizeEntry).filter(Boolean).sort((a, b) => b.ts - a.ts);
    S.settings = sanitizeSettings(settings, DEFAULTS);
    S.quizStats = sanitizeQuiz(qs);
    S.lock = sanitizeLock(lock);
  } catch (e) { toast('저장소를 열지 못했어요. 개인정보 보호 모드인지 확인해 주세요.'); }
  refreshCounts(); go('home'); resetIdle();
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    navigator.serviceWorker.register(ttPolicy ? ttPolicy.createScriptURL('sw.js') : 'sw.js').catch(() => {});
  }
})();
