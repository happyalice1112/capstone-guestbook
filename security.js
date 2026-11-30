/* security.js
 * 입력 검증 · 정규화 · 비밀번호 해시 등 보안 관련 순수 함수 모음.
 * DOM에 접근하지 않으므로 브라우저와 Node(테스트)에서 똑같이 동작합니다.
 */

export const ROLES = Object.freeze(['교수님', '학생', '기업 · 기관', '가족 · 지인', '기타']);
export const PICKS = Object.freeze(['AI 화재 인식', '자율 주행 · 회피', '사람 우선 안전 설계', '노즐 분사', '3D 구조 설계', '고장 대비 설계', '발표 · 시연']);
export const LIMITS = Object.freeze({ name: 20, msg: 300, question: 150, sign: 400000, importBytes: 30 * 1024 * 1024, importEntries: 5000 });
export const PIN_LEN = 6;
export const PBKDF2_ITER = 150000;
export const IDLE_OPTIONS = Object.freeze([0, 60, 120, 300]);

export const ID_RE = /^[a-z0-9]{4,40}$/i;
// PNG 시그니처(\x89PNG\r\n\x1a\n)의 base64 = iVBORw0KGgo
export const SIGN_RE = /^data:image\/png;base64,iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/;

// 제어문자, 방향 바꾸기 문자(RLO 등), 보이지 않는 문자 제거
const STRIP_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uFFF9-\uFFFB]/g;

const own = (o, k) => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
const isPlainObject = o => o !== null && typeof o === 'object' && !Array.isArray(o) && Object.prototype.toString.call(o) === '[object Object]';

/** 문자열만 받아 정규화하고, 코드포인트 기준으로 잘라 이모지·한글이 깨지지 않게 함 */
export function clean(s, max) {
  if (typeof s !== 'string') return '';
  return Array.from(s.normalize('NFC').replace(STRIP_RE, '')).slice(0, max).join('').trim();
}

export function safeSign(s) {
  return typeof s === 'string' && s.length < LIMITS.sign && SIGN_RE.test(s) ? s : null;
}

/** 저장·불러오기 모든 경로에서 사용하는 방명록 항목 검증. 통과 못 하면 null */
export function sanitizeEntry(e) {
  if (!isPlainObject(e)) return null;
  const id = own(e, 'id'), ts = own(e, 'ts');
  if (typeof id !== 'string' || !ID_RE.test(id)) return null;
  if (typeof ts !== 'number' || !Number.isFinite(ts) || ts < 1.5e12 || ts > 4.1e12) return null;
  const role = own(e, 'role');
  const rawPicks = own(e, 'picks');
  const picks = Array.isArray(rawPicks) ? [...new Set(rawPicks.filter(p => typeof p === 'string' && PICKS.includes(p)))] : [];
  const st = own(e, 'stars'), n = own(e, 'no');
  const consent = own(e, 'consent') === true;
  const out = {
    id, ts,
    no: Number.isInteger(n) && n > 0 && n < 1e6 ? n : 0,
    role: typeof role === 'string' && ROLES.includes(role) ? role : '',
    // 동의 기록이 없으면 이름·서명은 저장하지 않음
    name: consent ? clean(own(e, 'name'), LIMITS.name) : '',
    picks: Object.freeze(picks),
    stars: Number.isInteger(st) && st >= 0 && st <= 5 ? st : 0,
    msg: clean(own(e, 'msg'), LIMITS.msg),
    question: clean(own(e, 'question'), LIMITS.question),
    sign: consent ? safeSign(own(e, 'sign')) : null,
    consent
  };
  if (!out.msg && !out.sign) return null;
  return Object.freeze(out);
}

export function sanitizePinRecord(p) {
  if (!isPlainObject(p)) return null;
  const salt = own(p, 'salt'), hash = own(p, 'hash'), iter = own(p, 'iter');
  if (typeof salt !== 'string' || typeof hash !== 'string' || !/^[A-Za-z0-9+/=]{16,64}$/.test(salt) || !/^[A-Za-z0-9+/=]{40,64}$/.test(hash)) return null;
  return Object.freeze({ salt, hash, iter: Number.isInteger(iter) && iter >= 100000 && iter <= 5e6 ? iter : PBKDF2_ITER });
}

export function sanitizeSettings(s, defaults) {
  const out = { ...defaults };
  if (!isPlainObject(s)) return out;
  out.pinHash = sanitizePinRecord(own(s, 'pinHash'));
  const idle = own(s, 'idle'); if (IDLE_OPTIONS.includes(idle)) out.idle = idle;
  out.showSign = own(s, 'showSign') === true;
  return out;
}

export function sanitizeQuiz(q) {
  if (!isPlainObject(q)) return { plays: 0, total: 0 };
  const plays = own(q, 'plays'), total = own(q, 'total');
  return Number.isInteger(plays) && Number.isInteger(total) && plays >= 0 && total >= 0 && plays < 1e7 && total < 1e8 ? { plays, total } : { plays: 0, total: 0 };
}

export function sanitizeLock(l) {
  if (!isPlainObject(l)) return { fails: 0, until: 0 };
  const fails = own(l, 'fails'), until = own(l, 'until');
  return Number.isInteger(fails) && fails >= 0 && fails < 1e6 && Number.isFinite(until) && until >= 0 ? { fails, until } : { fails: 0, until: 0 };
}

/** 엑셀 수식 주입(CSV injection) 방지: 수식 시작 문자면 ' 를 붙여 글자로 취급 */
export function csvCell(v) {
  let s = v == null ? '' : String(v);
  if (/^[\s]*[=+\-@\t\r\uFF1D\uFF0B\uFF0D\uFF20]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}

/** 같은 숫자 반복, 오름·내림 연속 숫자 거부 */
export function isWeakPin(p) {
  if (typeof p !== 'string' || !new RegExp(`^\\d{${PIN_LEN}}$`).test(p)) return true;
  if (/^(\d)\1+$/.test(p)) return true;
  // 0→9→0 으로 이어지는 순환 연속(예: 890123)도 거부
  return '0123456789012345'.includes(p) || '9876543210987654'.includes(p);
}

const b64e = u8 => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

/** PBKDF2-SHA256으로 비밀번호를 해시. 원문은 저장하지 않음 */
export async function derivePin(pin, saltB64, iter = PBKDF2_ITER) {
  const c = globalThis.crypto;
  const salt = saltB64 ? b64d(saltB64) : c.getRandomValues(new Uint8Array(16));
  const key = await c.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await c.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, key, 256);
  return Object.freeze({ salt: b64e(salt), hash: b64e(new Uint8Array(bits)), iter });
}

/** 길이가 같은 두 문자열을 일정 시간에 비교 */
export function sameStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

export async function verifyPin(pin, rec) {
  const r = sanitizePinRecord(rec);
  if (!r || typeof pin !== 'string') return false;
  const d = await derivePin(pin, r.salt, r.iter);
  return sameStr(d.hash, r.hash);
}

/** 예측 불가능한 항목 ID (시간 + 64비트 난수) */
export function newId() {
  const rnd = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
  return Date.now().toString(36) + rnd;
}

/** 비밀번호 오입력 잠금 시간(ms): 5회부터 30초, 이후 2배씩 (최대 32분) */
export function lockDuration(fails, after = 5) {
  return fails < after ? 0 : 30000 * Math.pow(2, Math.min(6, fails - after));
}
