# 보안 설계 (Security)

전시장 아이폰 한 대에서 쓰는 오프라인 방명록 웹앱의 코드 수준 보안 정리입니다.
점검 스크립트: `node security-check.mjs` (정적 검사 + 단위 테스트, 88개 항목)

## 위협 모델
| 위협 | 대응 |
|---|---|
| 방문자가 입력한 글로 스크립트 실행(XSS) | HTML 문자열을 아예 만들지 않음. DOM은 `createElement` + `textContent`로만 생성. CSP Trusted Types로 `innerHTML` 등 위험 API 자체를 브라우저가 차단 |
| 조작된 백업 파일 불러오기 | `security.js`의 `sanitizeEntry`: 자기 속성만 읽기(prototype 무시), 타입 엄격 검사, 허용 목록, 길이 제한, PNG 시그니처 검사, 결과 freeze |
| 외부 스크립트/통신 | CSP `default-src 'none'`, `script-src 'self'`, `connect-src 'self'`. 외부 라이브러리·CDN 없음 (폰트도 자체 호스팅) |
| 관리자 비밀번호 유출·추측 | 코드에 기본값 없음, 첫 실행 시 직접 설정. PBKDF2-SHA256 15만 회 + 랜덤 salt, 원문 미저장. 약한 PIN(반복·연속·순환 연속) 거부. 5회 실패부터 30초 잠금, 이후 2배(최대 32분), 재시작해도 유지. 비교는 일정 시간 비교 |
| 관리자 화면 방치 | 3분 무조작, 앱 전환, 전시 모드 진입 시 자동 잠금 |
| 엑셀 수식 주입(CSV injection) | `=`, `+`, `-`, `@`, 탭 등으로 시작하는 칸은 `'`를 붙여 글자로 처리 |
| 클릭재킹 | iframe 안에서 실행되면 화면을 지우고 중단 |
| 개인정보 | 이름·서명은 선택이며 동의가 있어야 저장(동의 없으면 sanitize 단계에서 버림). 서명은 기본적으로 공개 화면에 숨김. 서버 없음, 기기 밖으로 전송 안 함 |
| 보이지 않는 문자로 내용 위장 | 제어문자, RLO 등 방향 바꾸기 문자, zero-width 문자 제거, NFC 정규화 |

## 코드 규칙
- `app.js`는 ES module: 전역 변수 없음, 상수는 `Object.freeze`
- 금지: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, 문자열 `setTimeout`, `javascript:` URL, 인라인 `<script>`/`style`/`on*`
- DOM 생성 헬퍼 `h()`는 허용된 속성만 설정(`on*`, `style`, `href` 차단), 이미지는 `robot.png`와 검증된 PNG data URL만
- Trusted Types 정책은 `sw`(서비스워커 URL `sw.js`만 허용) 하나뿐
- 서비스워커는 같은 출처의 정상(`basic`, 200) 응답만 캐시

## CSP
```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:;
font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self';
base-uri 'none'; form-action 'none'; object-src 'none';
require-trusted-types-for 'script'; trusted-types sw
```

## 한계 (알고 있는 것)
- 정적 호스팅(GitHub Pages)이라 응답 헤더를 못 바꿔 CSP는 meta 태그로 적용. `frame-ancestors`는 meta로 안 돼서 JS로 대신 막음.
- 관리자 잠금은 앱 안의 보호입니다. 기기를 Mac에 연결해 개발자 도구로 저장소를 직접 여는 공격은 막지 못하므로 아이폰 암호와 '사용법 유도'를 함께 쓰세요.
- Trusted Types를 지원하지 않는 브라우저에서는 그 한 겹이 빠지지만, 코드에 위험 API가 없으므로 XSS 방어는 그대로입니다.
