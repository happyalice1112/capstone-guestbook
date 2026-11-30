// 보안 자동 점검:  node security-check.mjs
// 1) 정적 검사: 위험한 코드 패턴(XSS sink, eval 등)과 CSP 설정 확인
// 2) 단위 테스트: security.js 의 검증·해시 함수 동작 확인
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const dir = path.dirname(fileURLToPath(import.meta.url));
const read = f => readFile(path.join(dir, f), 'utf8');
let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

/* ---------- 1. static analysis ---------- */
console.log('\n[1] 정적 검사');
const JS_FILES = ['app.js', 'security.js', 'sw.js'];
const SINKS = [
  ['innerHTML', /\.innerHTML\b/], ['outerHTML', /\.outerHTML\b/], ['insertAdjacentHTML', /insertAdjacentHTML/],
  ['document.write', /document\.write/], ['eval()', /\beval\s*\(/], ['new Function', /new\s+Function\s*\(/],
  ['setTimeout/setInterval(문자열)', /set(Timeout|Interval)\s*\(\s*['"`]/], ['javascript: URL', /javascript:/i],
  ['srcdoc', /srcdoc/], ['createContextualFragment', /createContextualFragment/], ['DOMParser', /DOMParser/],
  ['setAttribute(on*/style)', /setAttribute\(\s*['"`](on|style)/i], ['외부 URL 요청', /fetch\(\s*['"`]https?:/],
];
const stripComments = src => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
for (const f of JS_FILES) {
  const src = stripComments(await read(f));
  for (const [name, re] of SINKS) ok(!re.test(src), `${f}: ${name} 없음`);
}
const app = await read('app.js');
const urls = (stripComments(app).match(/https?:\/\/[^\s'"`]+/g) || []).filter(u => u !== 'http://www.w3.org/2000/svg');
ok(urls.length === 0, 'app.js: 외부 URL 없음 (SVG 네임스페이스 제외)');

const html = await read('index.html');
ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'index.html: 인라인 <script> 없음');
ok(!/\son[a-z]+\s*=/i.test(html), 'index.html: 인라인 이벤트 핸들러(on*) 없음');
ok(!/\sstyle\s*=/i.test(html), 'index.html: 인라인 style 속성 없음');
ok(!/<style/i.test(html), 'index.html: <style> 태그 없음');
ok(!/(src|href)\s*=\s*["']https?:/i.test(html), 'index.html: 외부 리소스 없음');
const csp = (html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/) || [])[1] || '';
const dirs = Object.fromEntries(csp.split(';').map(d => d.trim().split(/\s+/)).filter(d => d[0]).map(([k, ...v]) => [k, v]));
ok(dirs['default-src']?.join(' ') === "'none'", "CSP default-src 'none'");
ok(dirs['script-src']?.join(' ') === "'self'", "CSP script-src 'self' (unsafe-inline/eval 없음)");
ok(dirs['style-src']?.join(' ') === "'self'", "CSP style-src 'self' (unsafe-inline 없음)");
ok(dirs['object-src']?.join(' ') === "'none'" && dirs['base-uri']?.join(' ') === "'none'", 'CSP object-src/base-uri none');
ok(dirs['require-trusted-types-for']?.join(' ') === "'script'", 'CSP Trusted Types 강제');
ok(dirs['trusted-types']?.join(' ') === 'sw', 'CSP Trusted Types 정책은 sw 하나만');
ok(/name="referrer" content="no-referrer"/.test(html), 'Referrer-Policy no-referrer');
ok(/type="module" src="app.js"/.test(html), 'app.js는 ES module (전역 변수 없음)');

/* ---------- 2. unit tests ---------- */
console.log('\n[2] 단위 테스트 (security.js)');
const S = await import('./security.js');
const T = Date.now(), PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';

ok(S.clean('a\u202Eb\u0000c\u200Bd', 50) === 'abcd', 'clean: 제어문자·방향전환(RLO)·zero-width 제거');
ok(S.clean({ toString: () => 'x' }, 10) === '' && S.clean(123, 10) === '', 'clean: 문자열이 아니면 거부');
ok(S.clean('😀'.repeat(30), 20) === '😀'.repeat(20), 'clean: 이모지를 반으로 자르지 않음');
ok(S.clean('  공백  ', 20) === '공백', 'clean: 앞뒤 공백 제거');

const base = { id: 'abcd1234', ts: T, msg: '안녕하세요' };
ok(S.sanitizeEntry(base)?.msg === '안녕하세요', 'sanitizeEntry: 정상 항목 통과');
ok(S.sanitizeEntry({ ...base, id: '"><img src=x onerror=1>' }) === null, 'sanitizeEntry: 잘못된 id 거부');
ok(S.sanitizeEntry({ ...base, ts: 'now' }) === null && S.sanitizeEntry({ ...base, ts: 1 }) === null, 'sanitizeEntry: 잘못된 시간 거부');
ok(S.sanitizeEntry(Object.create(base)) === null, 'sanitizeEntry: 상속된(prototype) 속성 무시');
const polluted = S.sanitizeEntry(JSON.parse(`{"__proto__":{"isAdmin":true},"id":"abcd1234","ts":${T},"msg":"x"}`));
ok(polluted && !('isAdmin' in polluted) && !('isAdmin' in {}), 'sanitizeEntry: __proto__ 오염 차단');
ok(S.sanitizeEntry({ ...base, msg: { toString: () => '<b>x</b>' } }) === null, 'sanitizeEntry: 문자열이 아닌 메시지 거부');
ok(S.sanitizeEntry({ ...base, name: '홍길동', sign: PNG })?.name === '' && S.sanitizeEntry({ ...base, name: '홍길동', sign: PNG })?.sign === null, 'sanitizeEntry: 동의 없으면 이름·서명 버림');
ok(S.sanitizeEntry({ ...base, name: '홍길동', sign: PNG, consent: true })?.sign === PNG, 'sanitizeEntry: 동의 + 정상 PNG 서명 통과');
ok(S.sanitizeEntry({ ...base, sign: 'data:image/svg+xml;base64,PHN2Zz4=', consent: true })?.sign === null, 'sanitizeEntry: SVG 서명 거부');
ok(S.sanitizeEntry({ ...base, sign: 'javascript:alert(1)', consent: true })?.sign === null, 'sanitizeEntry: javascript: 서명 거부');
ok(S.sanitizeEntry({ ...base, sign: 'data:image/png;base64,AAAA', consent: true })?.sign === null, 'sanitizeEntry: PNG 시그니처 아니면 거부');
ok(S.sanitizeEntry({ ...base, role: '<script>' })?.role === '', 'sanitizeEntry: 목록에 없는 구분 거부');
ok(S.sanitizeEntry({ ...base, stars: '5' })?.stars === 0 && S.sanitizeEntry({ ...base, stars: 9 })?.stars === 0, 'sanitizeEntry: 별점 타입·범위 검사');
ok(S.sanitizeEntry({ ...base, picks: ['AI 화재 인식', '<b>', 7, 'AI 화재 인식'] })?.picks.join() === 'AI 화재 인식', 'sanitizeEntry: 선택 항목 허용 목록 + 중복 제거');
ok(Object.isFrozen(S.sanitizeEntry(base)), 'sanitizeEntry: 결과 객체 불변(freeze)');
ok(S.sanitizeEntry({ ...base, msg: 'x'.repeat(5000) })?.msg.length === 300, 'sanitizeEntry: 길이 제한');

ok(['=1+1', '+1', '-1', '@SUM(A1)', ' =1', '＝1', '\t=1'].every(v => S.csvCell(v).startsWith(`"'`)), 'csvCell: 수식 시작 문자 무력화');
ok(S.csvCell('정상 "따옴표"') === '"정상 ""따옴표"""', 'csvCell: 따옴표 이스케이프');

ok(['111111', '123456', '654321', '890123', '12345', 'abcdef', ''].every(S.isWeakPin), 'isWeakPin: 약한/형식 틀린 PIN 거부');
ok(!S.isWeakPin('482915'), 'isWeakPin: 정상 PIN 허용');
const rec = await S.derivePin('482915');
ok(!JSON.stringify(rec).includes('482915') && rec.iter >= 100000, 'derivePin: 원문 미저장, 반복 횟수 10만 이상');
ok(await S.verifyPin('482915', rec), 'verifyPin: 맞는 PIN 통과');
ok(!(await S.verifyPin('482916', rec)), 'verifyPin: 틀린 PIN 거부');
ok(!(await S.verifyPin('482915', { ...rec, hash: rec.hash.slice(0, -4) + 'AAAA' })), 'verifyPin: 변조된 해시 거부');
ok(!(await S.verifyPin('482915', { salt: 1, hash: 2 })) && !(await S.verifyPin('482915', null)), 'verifyPin: 잘못된 기록 거부');
const rec2 = await S.derivePin('482915');
ok(rec2.salt !== rec.salt && rec2.hash !== rec.hash, 'derivePin: 매번 다른 salt');

ok(S.sanitizeSettings({ pinHash: { salt: 'x', hash: 'y' }, idle: 999, showSign: 'yes' }, { pinHash: null, idle: 120, showSign: false }).pinHash === null, 'sanitizeSettings: 잘못된 PIN 기록 무시');
ok(S.sanitizeSettings({ idle: 999 }, { pinHash: null, idle: 120, showSign: false }).idle === 120, 'sanitizeSettings: 허용 목록 밖 값 무시');
ok(S.lockDuration(4) === 0 && S.lockDuration(5) === 30000 && S.lockDuration(6) === 60000 && S.lockDuration(99) === 1920000, 'lockDuration: 5회부터 30초, 2배 증가, 최대 32분');
ok(S.ID_RE.test(S.newId()) && S.newId() !== S.newId(), 'newId: 형식 맞고 매번 다름');
ok(Object.isFrozen(S.ROLES) && Object.isFrozen(S.PICKS) && Object.isFrozen(S.LIMITS), '상수 불변(freeze)');

console.log(`\n결과: ${pass} 통과, ${fail} 실패`);
process.exit(fail ? 1 : 0);
