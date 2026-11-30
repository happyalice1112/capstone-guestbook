/* 초기 화재 대응 소방 로봇 · 전시 방명록
 * 모든 데이터는 이 기기(IndexedDB)에만 저장되며 외부로 전송되지 않습니다.
 */
'use strict';

/* 다른 사이트가 이 앱을 iframe 안에 숨겨 넣는 것(클릭재킹) 방지 */
if (window.top !== window.self) {
  document.documentElement.innerHTML = '';
  throw new Error('framed');
}

/* ---------------- constants ---------------- */
const ROLES = ['교수님', '학생', '기업 · 기관', '가족 · 지인', '기타'];
const PICKS = ['AI 화재 인식', '자율 주행 · 회피', '사람 우선 안전 설계', '노즐 분사', '3D 구조 설계', '고장 대비 설계', '발표 · 시연'];
const QUIZ = [
  { q: '로봇 정면에 사람이 있으면 어떻게 할까요?', o: ['바로 물을 분사한다', '멈추고 분사하지 않는다', '사람 쪽으로 다가간다'], a: 1,
    e: '안전 설계의 1순위는 사람이에요. <b>정면에 사람이 있으면 정지하고 분사하지 않습니다.</b>' },
  { q: '카메라에 불이 보였을 때, 언제 "불"로 확정할까요?', o: ['1프레임만 보여도 바로', '점수 70 이상이 5프레임 연속일 때', '연기 센서만 반응해도'], a: 1,
    e: '한 장면의 오검출로는 펌프가 켜지지 않도록 <b>점수 70 이상 5프레임 연속</b>일 때만 불로 확정해요. (프레임 = 카메라 사진 1장)' },
  { q: 'AI 판단은 어디에서 이루어질까요?', o: ['인터넷 클라우드 서버', '로봇 안의 NPU', '관리자의 스마트폰'], a: 1,
    e: '<b>Grove Vision AI V2의 NPU</b>에서 직접 판단하는 온디바이스 AI예요. 추론 시간은 약 107 ms / 프레임입니다.' },
  { q: '의심 신호가 몇 번 연속이면 경고음을 울릴까요?', o: ['1회', '2회', '10회'], a: 1,
    e: '<b>의심 신호가 2회 연속</b>이면 경고음을 울려요.' },
  { q: '로봇이 한 장면에서 함께 검출하는 3가지는?', o: ['사람 · 불 · 물체', '연기 · 물 · 벽', '자동차 · 동물 · 사람'], a: 0,
    e: 'YOLOv8n 기반 모델이 <b>사람 · 불 · 물체</b> 3개 클래스를 한 장면에서 함께 검출해요.' }
];
const LIMITS = { name: 20, msg: 300, question: 150, sign: 400000, importBytes: 30 * 1024 * 1024, importEntries: 5000 };
const PIN_LEN = 6;
const PBKDF2_ITER = 150000;
const ADMIN_TIMEOUT = 180;          // 관리자 모드 자동 잠금(초)
const LOCK_AFTER = 5;               // 비밀번호 n회 틀리면 잠금
const DEFAULTS = { pinHash: null, idle: 120, showSign: false };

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
  return {
    all: () => tx('entries', 'readonly', s => s.getAll()),
    put: e => tx('entries', 'readwrite', s => s.put(e)),
    del: id => tx('entries', 'readwrite', s => s.delete(id)),
    clear: () => tx('entries', 'readwrite', s => s.clear()),
    get: k => tx('meta', 'readonly', s => s.get(k)),
    set: (k, v) => tx('meta', 'readwrite', s => s.put(v, k)),
  };
})();

/* ---------------- helpers ---------------- */
const S = { entries: [], settings: { ...DEFAULTS }, quizStats: { plays: 0, total: 0 }, lock: { fails: 0, until: 0 }, view: 'home', filter: '전체', admin: false };
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
// 제어문자·방향 바꾸기 문자(RLO 등) 제거
const clean = (s, max) => String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '').slice(0, max).trim();
const ID_RE = /^[a-z0-9]{4,40}$/i;
const SIGN_RE = /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/;
const safeSign = s => (typeof s === 'string' && s.length < LIMITS.sign && SIGN_RE.test(s)) ? s : null;
const fmtTime = ts => { const d = new Date(ts); return `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`; };
const starStr = n => n ? '★'.repeat(n) + '☆'.repeat(5 - n) : '';
const showSignPublic = () => S.admin || S.settings.showSign;
let toastT;
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('on'), 2400); }

/* 저장/불러오기 데이터는 항상 이 함수를 거쳐 형식·길이를 검사합니다 */
function sanitizeEntry(e) {
  if (!e || typeof e !== 'object') return null;
  const id = String(e.id ?? '');
  const ts = Number(e.ts);
  if (!ID_RE.test(id) || !Number.isFinite(ts) || ts < 1.5e12 || ts > 4.1e12) return null;
  const picks = Array.isArray(e.picks) ? [...new Set(e.picks.filter(p => PICKS.includes(p)))] : [];
  const stars = Number.isInteger(+e.stars) && +e.stars >= 0 && +e.stars <= 5 ? +e.stars : 0;
  const no = Number.isInteger(+e.no) && +e.no > 0 && +e.no < 1e6 ? +e.no : 0;
  const out = {
    id, ts, no, role: ROLES.includes(e.role) ? e.role : '', name: clean(e.name, LIMITS.name), picks, stars,
    msg: clean(e.msg, LIMITS.msg), question: clean(e.question, LIMITS.question), sign: safeSign(e.sign), consent: e.consent === true
  };
  // 동의 기록이 없는 이름·서명은 버립니다
  if (!out.consent) { out.name = ''; out.sign = null; }
  if (!out.msg && !out.sign) return null;
  return out;
}

/* ---------------- PIN (PBKDF2 해시로만 저장) ---------------- */
const b64e = u8 => btoa(String.fromCharCode(...u8));
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function derivePin(pin, saltB64) {
  const salt = saltB64 ? b64d(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return { salt: b64e(salt), hash: b64e(new Uint8Array(bits)) };
}
function sameStr(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function verifyPin(pin) {
  const ph = S.settings.pinHash; if (!ph) return false;
  const d = await derivePin(pin, ph.salt); return sameStr(d.hash, ph.hash);
}
function saveSettings() { return DB.set('settings', S.settings).catch(() => {}); }

/* ---------------- navigation ---------------- */
function go(v) {
  if (v === 'admin' && !S.admin) return;
  const cur = document.querySelector('.view.on');
  const next = $('v-' + v);
  if (!next) return;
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

/* 모든 버튼은 data-go / data-act 로 연결 (인라인 스크립트 없음 → 엄격한 CSP 적용 가능) */
const ACTIONS = {
  hideInstall, clearSig: () => sig.clear(), submit: () => submitEntry(), resetForm: () => confirmReset(),
  openShow: () => openShow(), closeShow: () => closeShow(), thanksTo: el => closeThanks(el.dataset.to),
  closePin: () => closePin(), exitAdmin: () => exitAdmin(), exportCSV: () => exportCSV(), exportJSON: () => exportJSON(),
  pickImport: () => $('importFile').click(), changePin: () => changePin(), wipeAll: () => wipeAll(),
  startQuiz: () => startQuiz(), delEntry: el => delEntry(el.dataset.id)
};
document.addEventListener('click', e => {
  const a = e.target.closest('[data-act]');
  if (a && ACTIONS[a.dataset.act]) { e.stopPropagation(); ACTIONS[a.dataset.act](a); return; }
  const g = e.target.closest('[data-go]');
  if (g) go(g.dataset.go);
});

/* about: jump chips */
const aboutView = $('v-about');
document.querySelectorAll('#jump button').forEach(b => b.addEventListener('click', () => {
  const t = $(b.dataset.to); aboutView.scrollTo({ top: t.offsetTop - 64, behavior: 'smooth' });
}));
aboutView.addEventListener('scroll', () => {
  let curId = 's-bg';
  document.querySelectorAll('#v-about .sec').forEach(s => { if (s.offsetTop - 120 <= aboutView.scrollTop) curId = s.id; });
  document.querySelectorAll('#jump button').forEach(b => {
    const on = b.dataset.to === curId;
    if (on && !b.classList.contains('on')) b.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' });
    b.classList.toggle('on', on);
  });
}, { passive: true });

/* ---------------- write form ---------------- */
const form = { role: '', picks: new Set(), stars: 0 };
function renderChips() {
  $('roleChips').innerHTML = ROLES.map((r, i) => `<button class="chip${form.role === r ? ' on' : ''}" data-r="${i}">${esc(r)}</button>`).join('');
  $('pickChips').innerHTML = PICKS.map((p, i) => `<button class="chip${form.picks.has(p) ? ' on' : ''}" data-p="${i}">${esc(p)}</button>`).join('');
  $('stars').innerHTML = [1, 2, 3, 4, 5].map(n => `<button data-s="${n}" class="${n <= form.stars ? 'on' : ''}" aria-label="${n}점"><svg viewBox="0 0 24 24"><path d="M12 2.8l2.85 5.78 6.38.93-4.62 4.5 1.09 6.35L12 17.36l-5.7 3 1.09-6.35-4.62-4.5 6.38-.93z"/></svg></button>`).join('');
}
$('roleChips').addEventListener('click', e => { const b = e.target.closest('[data-r]'); if (!b) return; const r = ROLES[+b.dataset.r]; form.role = form.role === r ? '' : r; renderChips(); });
$('pickChips').addEventListener('click', e => { const b = e.target.closest('[data-p]'); if (!b) return; const p = PICKS[+b.dataset.p]; form.picks.has(p) ? form.picks.delete(p) : form.picks.add(p); renderChips(); });
$('stars').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (!b) return; const n = +b.dataset.s; form.stars = form.stars === n ? 0 : n; renderChips(); });
$('fMsg').addEventListener('input', e => { $('msgLen').textContent = e.target.value.length; });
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
  function paint(ctx) { for (const s of strokes) { ctx.beginPath(); s.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)); if (s.length === 1) ctx.lineTo(s[0].x + .1, s[0].y); ctx.stroke(); } }
  function redraw() { g.clearRect(0, 0, c.width, c.height); style(g); paint(g); }
  const pt = e => { const r = c.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  const count = () => strokes.reduce((n, s) => n + s.length, 0);
  c.addEventListener('pointerdown', e => {
    e.preventDefault(); if (count() > MAX_POINTS) return;
    c.setPointerCapture(e.pointerId); drawing = true; last = pt(e); strokes.push([last]); dirty = true; $('sigHint').style.display = 'none';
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
  return {
    resize, get dirty() { return dirty; },
    clear() { strokes = []; dirty = false; redraw(); $('sigHint').style.display = ''; },
    toDataURL() {
      if (!dirty) return null;
      let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
      strokes.flat().forEach(p => { x0 = Math.min(x0, p.x); y0 = Math.min(y0, p.y); x1 = Math.max(x1, p.x); y1 = Math.max(y1, p.y); });
      const pad = 8; x0 -= pad; y0 -= pad; x1 += pad; y1 += pad;
      const w = x1 - x0, h = y1 - y0, sc = Math.min(2, 520 / w, 220 / h);
      const o = document.createElement('canvas'); o.width = Math.max(1, Math.round(w * sc)); o.height = Math.max(1, Math.round(h * sc));
      const og = o.getContext('2d'); og.scale(sc, sc); og.translate(-x0, -y0); style(og); paint(og);
      return o.toDataURL('image/png');
    }
  };
})();

function formDirty() { return form.role || form.picks.size || form.stars || $('fName').value.trim() || $('fMsg').value.trim() || $('fQ').value.trim() || sig.dirty; }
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
    const no = S.entries.reduce((m, e) => Math.max(m, e.no || 0), 0) + 1;
    const raw = {
      id: Date.now().toString(36) + Array.from(crypto.getRandomValues(new Uint8Array(6)), b => (b % 36).toString(36)).join(''), no, ts: Date.now(),
      role: form.role, name, picks: [...form.picks], stars: form.stars,
      msg, question: clean($('fQ').value, LIMITS.question), sign: sig.toDataURL(), consent: consent && !!(name || sig.dirty)
    };
    const e = sanitizeEntry(raw);
    if (!e) throw new Error('invalid');
    await DB.put(e);
    S.entries.unshift(e); lastSubmit = Date.now();
    document.activeElement && document.activeElement.blur();
    resetForm(); refreshCounts();
    showThanks(e);
  } catch (err) {
    console.error(err); toast('저장하지 못했어요. 다시 시도해 주세요.');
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
function entryHTML(e) {
  const sg = safeSign(e.sign);
  return `<article class="card entry">
    <div class="h">${e.role ? `<span class="badge">${esc(e.role)}</span>` : ''}<span class="nm">${esc(e.name || '익명의 방문자')}</span>${e.stars ? `<span class="st">${starStr(e.stars)}</span>` : ''}</div>
    ${e.msg ? `<p class="m">${esc(e.msg)}</p>` : ''}
    ${e.picks && e.picks.length ? `<div class="pk">${e.picks.map(p => `<span>#${esc(p)}</span>`).join('')}</div>` : ''}
    ${e.question ? `<div class="qq"><b>Q.</b> ${esc(e.question)}</div>` : ''}
    ${sg ? (showSignPublic() ? `<img class="sg" src="${sg}" alt="서명">` : `<div class="sg-hidden">✍︎ 서명을 남겼어요</div>`) : ''}
    <div class="f"><span>No.${e.no} · ${fmtTime(e.ts)}</span><button class="del" data-act="delEntry" data-id="${esc(e.id)}">삭제</button></div>
  </article>`;
}
function renderWall() {
  const counts = {}; S.entries.forEach(e => { if (e.role) counts[e.role] = (counts[e.role] || 0) + 1; });
  const fs = ['전체', ...ROLES.filter(r => counts[r])];
  if (!fs.includes(S.filter)) S.filter = '전체';
  $('filters').innerHTML = fs.map((f, i) => `<button class="chip${S.filter === f ? ' on' : ''}" data-f="${i}">${esc(f)} ${f === '전체' ? S.entries.length : counts[f]}</button>`).join('');
  $('filters').dataset.list = JSON.stringify(fs);
  const list = S.filter === '전체' ? S.entries : S.entries.filter(e => e.role === S.filter);
  $('wallCount').textContent = S.entries.length;
  $('entries').innerHTML = list.length ? list.map(entryHTML).join('') :
    `<div class="empty">아직 방명록이 없어요.<button class="btn primary sm" data-go="write">첫 방명록 남기기</button></div>`;
}
$('filters').addEventListener('click', e => { const b = e.target.closest('[data-f]'); if (!b) return; const fs = JSON.parse($('filters').dataset.list || '[]'); S.filter = fs[+b.dataset.f] || '전체'; renderWall(); });
async function delEntry(id) {
  if (!S.admin || !ID_RE.test(id || '')) return;
  if (!confirm('이 방명록을 삭제할까요? 되돌릴 수 없어요.')) return;
  await DB.del(id); S.entries = S.entries.filter(x => x.id !== id);
  renderWall(); refreshCounts(); toast('삭제했어요');
}

/* 전시 모드 */
let showTimer, showIdx = 0;
function renderShowItem() {
  const body = $('showBody'); const list = S.entries.filter(e => e.msg || (S.settings.showSign && e.sign));
  $('showCount').textContent = S.entries.length;
  if (!list.length) { body.innerHTML = `<div class="msg">첫 번째 방명록의 주인공이 되어 주세요.</div><div class="who">화면을 눌러 바로 남길 수 있어요.</div>`; return; }
  const e = list[showIdx % list.length];
  const sg = S.settings.showSign ? safeSign(e.sign) : null;
  body.style.opacity = 0;
  setTimeout(() => {
    body.innerHTML = `${e.msg ? `<div class="msg">“${esc(e.msg)}”</div>` : ''}${sg ? `<img src="${sg}" alt="">` : ''}
      <div class="who">${e.role ? esc(e.role) + ' · ' : ''}${esc(e.name || '익명의 방문자')}${e.stars ? ' · ' + starStr(e.stars) : ''}</div>`;
    body.style.opacity = 1;
  }, 450);
}
function openShow() {
  if (S.admin) exitAdmin(true);   // 전시 화면을 띄울 땐 관리자 모드를 잠급니다
  showIdx = 0; renderShowItem(); openOv($('show')); clearInterval(showTimer); showTimer = setInterval(() => { showIdx++; renderShowItem(); }, 6000);
}
function closeShow() { clearInterval(showTimer); closeOv($('show')); go('write'); }

/* ---------------- home ---------------- */
let latestIdx = 0;
function renderLatest() {
  const box = $('latestBody'); const list = S.entries.filter(e => e.msg).slice(0, 10);
  if (!list.length) { box.innerHTML = `<p class="q empty-q">아직 방명록이 없어요. 첫 번째로 남겨 주세요!</p>`; return; }
  const e = list[latestIdx % list.length];
  box.style.opacity = 0;
  setTimeout(() => {
    box.innerHTML = `<p class="q">“${esc(e.msg)}”</p><div class="who">${e.role ? esc(e.role) + ' · ' : ''}${esc(e.name || '익명의 방문자')} · ${fmtTime(e.ts)}</div>`;
    box.style.opacity = 1;
  }, 380);
}
function refreshCounts() {
  $('homeCount').textContent = S.entries.length;
  latestIdx = 0; renderLatest();
  if (S.view === 'admin') renderAdmin();
}
setInterval(() => { if (S.view === 'home' && S.entries.filter(e => e.msg).length > 1) { latestIdx++; renderLatest(); } }, 5500);

const standalone = window.navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
if (isIOS && !standalone && !localStorage.getItem('hideInstall')) $('installTip').style.display = 'block';
function hideInstall() { $('installTip').style.display = 'none'; localStorage.setItem('hideInstall', '1'); }

/* ---------------- quiz ---------------- */
const quiz = { active: false, i: 0, score: 0 };
function renderQuizIntro() {
  quiz.active = false;
  $('quizWrap').innerHTML = `<span class="label">1분 퀴즈</span><h2>소방 로봇,<br>얼마나 알고 계세요?</h2>
    <p class="sub">발표 내용으로 만든 ${QUIZ.length}문제예요. 로봇을 둘러보면서 풀어 보세요.</p>
    <div class="robot-stage xs" style="margin:18px auto"><img src="robot.png" alt=""></div>
    <button class="btn primary" data-act="startQuiz">시작하기</button>
    ${S.quizStats.plays ? `<p class="src center">지금까지 ${S.quizStats.plays}명이 참여했어요</p>` : ''}`;
}
function startQuiz() { quiz.active = true; quiz.i = 0; quiz.score = 0; renderQuestion(); }
function renderQuestion() {
  const q = QUIZ[quiz.i];
  $('quizWrap').innerHTML = `<span class="label">문제 ${quiz.i + 1} / ${QUIZ.length}</span>
    <div class="qbar"><i style="width:${quiz.i / QUIZ.length * 100}%"></i></div>
    <p class="qtext">${esc(q.q)}</p>
    <div class="opts">${q.o.map((o, k) => `<button class="opt" data-k="${k}">${esc(o)}</button>`).join('')}</div>
    <div class="explain" id="explain"></div>
    <button class="btn primary mt14" id="nextQ" style="display:none">${quiz.i + 1 < QUIZ.length ? '다음 문제' : '결과 보기'}</button>`;
  $('v-quiz').scrollTop = 0;
  requestAnimationFrame(() => { const bar = document.querySelector('.qbar i'); if (bar) bar.style.width = `${(quiz.i + 1) / QUIZ.length * 100}%`; });
  document.querySelectorAll('.opt').forEach(b => b.addEventListener('click', () => {
    const k = +b.dataset.k, ok = k === q.a;
    if (ok) quiz.score++;
    document.querySelectorAll('.opt').forEach((x, j) => { x.disabled = true; if (j === q.a) x.classList.add('right'); else if (j === k) x.classList.add('wrong'); });
    const ex = $('explain'); ex.innerHTML = (ok ? '<b>정답이에요!</b> ' : '<b>아쉬워요.</b> ') + q.e; ex.style.display = 'block';   // q.e는 앱에 고정된 문구
    const nb = $('nextQ'); nb.style.display = 'flex';
    nb.onclick = () => { quiz.i++; quiz.i < QUIZ.length ? renderQuestion() : finishQuiz(); };
  }));
}
function finishQuiz() {
  quiz.active = false;
  S.quizStats.plays++; S.quizStats.total += quiz.score;
  DB.set('quiz', S.quizStats).catch(() => {});
  const msg = quiz.score === QUIZ.length ? '만점! 저희 팀원 하셔도 되겠어요.' : quiz.score >= 3 ? '훌륭해요! 로봇을 잘 이해하셨어요.' : '로봇 소개를 둘러보면 금방 만점이에요.';
  $('quizWrap').innerHTML = `<span class="label">결과</span>
    <div class="score">${quiz.score}<small> / ${QUIZ.length}</small></div>
    <p class="sub result-msg">${msg}</p>
    <button class="btn primary" data-go="write">방명록에 한마디 남기기</button>
    <div class="row mt10"><button class="btn ghost sm" data-act="startQuiz">다시 풀기</button><button class="btn ghost sm" data-go="about">로봇 소개 보기</button></div>`;
}

/* ---------------- admin / PIN ---------------- */
let secretTaps = 0, secretT;
$('secret').addEventListener('click', () => {
  secretTaps++; clearTimeout(secretT); secretT = setTimeout(() => secretTaps = 0, 2500);
  if (secretTaps < 5) return;
  secretTaps = 0;
  if (!S.settings.pinHash) askPin('setup', ok => ok && enterAdmin());
  else askPin('check', ok => ok && enterAdmin());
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
  $('pad').innerHTML = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', '⌫'].map(k => k ? `<button data-k="${k}" aria-label="${k === '⌫' ? '지우기' : k}">${k}</button>` : '<span></span>').join('');
}
function drawDots() { [...$('pinDots').children].forEach((d, i) => d.classList.toggle('f', i < pinUI.buf.length)); }
function setPinText(title, sub) { $('pinTitle').textContent = title; $('pinSub').textContent = sub; }
function askPin(mode, cb) {
  Object.assign(pinUI, { buf: '', cb, mode, first: '', busy: false });
  $('pinMsg').textContent = '';
  if (mode === 'setup') setPinText('관리자 비밀번호 만들기', '처음 한 번만 설정해요 · 숫자 6자리');
  else if (mode === 'new') setPinText('새 비밀번호', '숫자 6자리');
  else setPinText('관리자 비밀번호', '숫자 6자리');
  drawDots(); openOv($('pin')); updateLock();
}
function closePin() { clearInterval(pinUI.lockTick); closeOv($('pin')); const cb = pinUI.cb; pinUI.cb = null; cb && cb(false); }
function finishPin(ok) { clearInterval(pinUI.lockTick); const cb = pinUI.cb; pinUI.cb = null; closeOv($('pin')); cb && cb(ok); }
function pinError(msg) {
  $('pinDots').classList.add('err'); setTimeout(() => $('pinDots').classList.remove('err'), 400);
  pinUI.buf = ''; drawDots(); $('pinMsg').textContent = msg;
}
function updateLock() {
  clearInterval(pinUI.lockTick);
  const tick = () => {
    const left = Math.ceil((S.lock.until - Date.now()) / 1000);
    const locked = pinUI.mode === 'check' && left > 0;
    $('pad').querySelectorAll('button').forEach(b => b.disabled = locked);
    if (locked) $('pinMsg').textContent = `너무 많이 틀렸어요. ${left}초 후 다시 시도하세요`;
    else { if (/초 후 다시/.test($('pinMsg').textContent)) $('pinMsg').textContent = ''; clearInterval(pinUI.lockTick); }
  };
  tick(); pinUI.lockTick = setInterval(tick, 500);
}
$('pad').addEventListener('click', async e => {
  const b = e.target.closest('[data-k]'); if (!b || b.disabled || pinUI.busy) return; const k = b.dataset.k;
  if (k === '⌫') pinUI.buf = pinUI.buf.slice(0, -1); else if (pinUI.buf.length < PIN_LEN) pinUI.buf += k;
  drawDots();
  if (pinUI.buf.length < PIN_LEN) return;
  pinUI.busy = true;
  try {
    if (pinUI.mode === 'check') {
      if (Date.now() < S.lock.until) return;
      if (await verifyPin(pinUI.buf)) { S.lock = { fails: 0, until: 0 }; DB.set('lock', S.lock).catch(() => {}); finishPin(true); }
      else {
        S.lock.fails++;
        if (S.lock.fails >= LOCK_AFTER) S.lock.until = Date.now() + 30000 * Math.pow(2, Math.min(6, S.lock.fails - LOCK_AFTER));
        DB.set('lock', S.lock).catch(() => {});
        pinError(`비밀번호가 달라요 (${S.lock.fails}회)`); updateLock();
      }
    } else if (pinUI.mode === 'setup' || pinUI.mode === 'new') {
      if (/^(\d)\1+$/.test(pinUI.buf) || '0123456789012'.includes(pinUI.buf) || '9876543210987'.includes(pinUI.buf)) { pinError('같은 숫자나 연속된 숫자는 쓸 수 없어요'); return; }
      pinUI.first = pinUI.buf; pinUI.buf = ''; pinUI.mode = pinUI.mode === 'setup' ? 'setup2' : 'new2';
      setPinText('한 번 더 입력', '확인을 위해 같은 번호를 입력하세요'); $('pinMsg').textContent = ''; drawDots();
    } else if (pinUI.mode === 'setup2' || pinUI.mode === 'new2') {
      if (!sameStr(pinUI.buf, pinUI.first)) { pinUI.mode = pinUI.mode === 'setup2' ? 'setup' : 'new'; setPinText('다시 설정', '두 번 입력한 번호가 달랐어요 · 숫자 6자리'); pinError(''); return; }
      S.settings.pinHash = await derivePin(pinUI.buf); await saveSettings();
      S.lock = { fails: 0, until: 0 }; DB.set('lock', S.lock).catch(() => {});
      toast('관리자 비밀번호를 저장했어요'); finishPin(true);
    }
  } finally { pinUI.busy = false; }
});
function changePin() { if (S.admin) askPin('new', () => armAdminTimer()); }

$('setIdle').addEventListener('change', e => { S.settings.idle = +e.target.value; saveSettings(); resetIdle(); toast('저장했어요'); });
$('setSign').addEventListener('change', e => { S.settings.showSign = e.target.checked; saveSettings(); updateSigNote(); toast(e.target.checked ? '공개 화면에 서명을 표시해요' : '서명을 공개 화면에서 숨겼어요'); });

function bars(el, obj, order) {
  const keys = (order || Object.keys(obj)).filter(k => obj[k]);
  const max = Math.max(1, ...keys.map(k => obj[k]));
  $(el).innerHTML = keys.length ? keys.map(k => `<div class="b"><span>${esc(k)}</span><i style="width:${(obj[k] / max * 100).toFixed(1)}%"></i><em>${obj[k]}</em></div>`).join('') : '<span class="muted" style="font-size:13px">아직 데이터가 없어요</span>';
}
function renderAdmin() {
  if (!S.admin) return;
  const E = S.entries;
  $('aTotal').textContent = E.length;
  const rated = E.filter(e => e.stars); $('aAvg').textContent = rated.length ? (rated.reduce((s, e) => s + e.stars, 0) / rated.length).toFixed(1) : '-';
  $('aQuiz').textContent = S.quizStats.plays;
  const roles = {}; E.forEach(e => { const r = e.role || '미선택'; roles[r] = (roles[r] || 0) + 1; });
  bars('aRoles', roles, [...ROLES, '미선택']);
  const picks = {}; E.forEach(e => (e.picks || []).forEach(p => picks[p] = (picks[p] || 0) + 1));
  bars('aPicks', picks, [...PICKS].sort((a, b) => (picks[b] || 0) - (picks[a] || 0)));
  const hours = {}; E.forEach(e => { const h = new Date(e.ts).getHours() + '시'; hours[h] = (hours[h] || 0) + 1; });
  bars('aHours', hours, Object.keys(hours).sort((a, b) => parseInt(a) - parseInt(b)));
  const qs = E.filter(e => e.question);
  $('aQs').innerHTML = qs.length ? qs.map(e => `<p><b>Q.</b> ${esc(e.question)} <span class="muted">(${esc(e.name || '익명')}${e.role ? ', ' + esc(e.role) : ''})</span></p>`).join('') : '<span class="muted">아직 질문이 없어요</span>';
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
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
const stamp = () => { const d = new Date(); return `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}_${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}`; };
// 엑셀 수식 주입 방지: =, +, -, @ 등으로 시작하는 칸은 앞에 ' 를 붙여 글자로만 취급
const csvCell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r\uFF1D\uFF0B\uFF0D\uFF20]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function exportCSV() {
  if (!S.admin) return;
  if (!S.entries.length) return toast('내보낼 방명록이 없어요');
  const rows = [['번호', '작성 시각', '구분', '이름', '응원 점수', '인상 깊었던 부분', '한마디', '질문', '서명', '개인정보 동의']];
  [...S.entries].sort((a, b) => a.no - b.no).forEach(e => {
    const d = new Date(e.ts);
    rows.push([e.no, `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`,
      e.role, e.name, e.stars || '', (e.picks || []).join(', '), e.msg, e.question, e.sign ? 'O' : '', e.consent ? 'O' : '']);
  });
  const csv = '\uFEFF' + rows.map(r => r.map(csvCell).join(',')).join('\r\n');
  shareOrDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `방명록_${stamp()}.csv`);
  armAdminTimer();
}
function exportJSON() {
  if (!S.admin) return;
  const data = { app: 'capstone-guestbook', version: 2, exportedAt: new Date().toISOString(), quiz: S.quizStats, entries: S.entries };
  shareOrDownload(new Blob([JSON.stringify(data)], { type: 'application/json' }), `방명록_백업_${stamp()}.json`);
  armAdminTimer();
}
$('importFile').addEventListener('change', async e => {
  const input = e.target, f = input.files[0]; input.value = '';
  if (!f || !S.admin) return;
  if (f.size > LIMITS.importBytes) return toast('파일이 너무 커요 (최대 30MB)');
  try {
    const data = JSON.parse(await f.text());
    const list = Array.isArray(data) ? data : data && data.entries;
    if (!Array.isArray(list)) throw new Error('format');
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
    document.activeElement && document.activeElement.blur();
    resetForm(); quiz.active = false;
    if (S.admin) exitAdmin(true);
    go('home'); resetIdle();
  }, S.settings.idle * 1000);
}
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => document.addEventListener(ev, resetIdle, { capture: true, passive: true }));
// 앱을 백그라운드로 보내면 관리자 모드 잠금
document.addEventListener('visibilitychange', () => { if (document.hidden && S.admin) exitAdmin(true); });

/* ---------------- boot ---------------- */
(async function boot() {
  renderChips(); renderPad();
  try {
    const [entries, settings, qs, lock] = await Promise.all([DB.all(), DB.get('settings'), DB.get('quiz'), DB.get('lock')]);
    S.entries = (entries || []).map(sanitizeEntry).filter(Boolean).sort((a, b) => b.ts - a.ts);
    if (settings && typeof settings === 'object') {
      S.settings = {
        pinHash: settings.pinHash && typeof settings.pinHash.salt === 'string' && typeof settings.pinHash.hash === 'string' ? settings.pinHash : null,
        idle: [0, 60, 120, 300].includes(settings.idle) ? settings.idle : DEFAULTS.idle,
        showSign: settings.showSign === true
      };
    }
    if (qs && Number.isFinite(qs.plays) && Number.isFinite(qs.total)) S.quizStats = { plays: qs.plays, total: qs.total };
    if (lock && Number.isFinite(lock.fails) && Number.isFinite(lock.until)) S.lock = lock;
  } catch (e) { console.error(e); toast('저장소를 열지 못했어요. 개인정보 보호 모드인지 확인해 주세요.'); }
  refreshCounts(); go('home'); resetIdle();
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
})();
