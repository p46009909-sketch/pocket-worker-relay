import { DAY, SCOPES, check, digest, fields, json, random, seal } from "./common.js";
import { pairingLifetime } from "./pair-invitation.js";

export const flowCookie = key => "pw_flow=" + key + "; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=600";
export const deviceOwner = id => "paired-device:" + id;
export const isDeviceOwner = owner => owner.startsWith("paired-device:");

export function loginPage(cfg, flow, error = "") {
  const ko = flow.ko;
  const t = (en, kr) => ko ? kr : en;
  const message = error === "key" && !cfg.OWNER_SETUP_KEY ? t("The administrator password did not match.","관리자 비밀번호를 다시 확인하세요.") : error === "key" ? t("The personal relay key did not match. To pair a phone, use the six-digit code above.", "개인 Relay 키가 맞지 않습니다. 폰을 연결하려면 위에 공기계의 6자리 코드를 입력하세요.") :
    error === "limit" ? t("Too many attempts. Try again in one minute.", "요청이 많습니다. 1분 뒤 다시 시도하세요.") :
    error ? t("Enter the latest six digits from the spare phone. Check that its relay address matches this site.", "공기계에 지금 보이는 6자리를 입력해 주세요. 공기계의 중계 주소가 현재 사이트와 같은지도 확인해 주세요.") : "";
  const direct = "<form method=post action='"+(flow.webDirect?"/web/pair":"/oauth/pair")+"' id='device-pair' data-retry='"+(error==="code"?"code":"")+"'><label>"+t("Pairing code","공기계 페어링 코드")+"<input id='digits' name='digits' inputmode=numeric pattern='[0-9]{6}' maxlength=16 required autocomplete=off placeholder='000000'></label><input type=hidden name=ticket id=ticket><input type=hidden name=language value='"+(ko?"ko":"en")+"'><button>"+(flow.webDirect?t("Sign in with device code","기기 코드로 로그인"):t("Connect device","기기 연결"))+"</button></form>";
  const personal = !flow.webDirect && (cfg.OWNER_SETUP_KEY || cfg.SETUP_CODE) ? "<details"+(error==="key" || cfg.SETUP_CODE && !cfg.OWNER_SETUP_KEY ? " open" : "")+"><summary>"+(cfg.OWNER_SETUP_KEY ? t("Use a personal relay key","개인 Relay 키로 로그인") : t("Use administrator password","관리자 비밀번호로 로그인"))+"</summary><form method=post action='/oauth/owner'><label>"+(cfg.OWNER_SETUP_KEY ? t("Personal relay key","개인 Relay 연결 키") : t("Administrator password","관리자 비밀번호"))+"<input required type=password name=key autocomplete=current-password></label><button>"+t("Connect to my devices","내 기기 제어 허용")+"</button></form></details>" : "";
  const identity = !flow.webDirect && cfg.OPENAI_IDENTITY_CLIENT_ID ? "<p><a href='/oauth/identity'>"+t("Continue with ChatGPT","ChatGPT로 계속")+"</a></p>" : "";
  return "<h2>"+t("Pair your Android phone","공기계 연결")+"</h2><p>"+t("Enter the code on the worker. You will confirm the same phrase on both screens.", "공기계 화면에 뜬 코드를 입력하세요. 다음 화면에서 두 기기의 확인 문구를 비교합니다.")+"</p>"+direct+(message?"<p role=alert>"+message+"</p>":"")+personal+identity+"<script src='/pair-login.js' defer></script>";
}

async function reservePair(registry, flowKey, digits, ticket, ko, ip) {
  await registry.limit("claim:" + ip, 6);
  await registry.limit("public-claim", 60);
  const p = /^\d{6}$/.test(digits) && registry.get("p:" + digits);
  check(p && (!ticket || await digest(ticket) === p.ticket) &&
    (!p.owner || p.loginFlow === flowKey), 404, "PAIRING_UNAVAILABLE");
  if (!p.owner) {
    p.owner = p.boundOwner || deviceOwner(p.deviceId);
    p.label = ko ? "페어링 중인 컨트롤러" : "Pairing controller";
    p.phrase = random().slice(0, 8);
    p.loginFlow = flowKey;
    await registry.put("p:" + digits, p, p.expires);
  }
  return p;
}

export async function claimForLogin(registry, flowKey, flow, form, ip) {
  const digits = (form.get("digits") || "").replace(/\s/g,"");
  await reservePair(registry, flowKey, digits, form.get("ticket") || "", flow.ko, ip);
  flow.pair = digits;
  await registry.put("f:" + flowKey, flow, flow.until);
}

const proofValue = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);

export async function nativePair(registry, operation, data, ip) {
  fields(data, operation === "start" ? ["handle","codeChallenge","code","ticket","language"] : ["handle","verifier"]);
  check(proofValue(data.handle), 400, "INVALID_PAIR_PROOF");
  const key = "n:" + await digest(data.handle);
  if (operation === "start") {
    check(proofValue(data.codeChallenge), 400, "INVALID_PAIR_PROOF");
    const ticket = data.ticket || "";
    check(ticket ? !data.code && /^\d{6}\.[A-Za-z0-9_-]{43}$/.test(ticket) : typeof data.code === "string", 400, "INVALID_PAIR_CODE");
    const digits = ticket ? ticket.slice(0, 6) : data.code;
    const flowKey = "native:" + await digest(data.handle + "|" + data.codeChallenge);
    const old = registry.get(key);
    check(!old || old.flowKey === flowKey && old.digits === digits, 409, "PAIRING_UNAVAILABLE");
    const p = await reservePair(registry, flowKey, digits, ticket, data.language === "ko", ip);
    if (!old) await registry.put(key, { flowKey, digits, challenge: data.codeChallenge, pairingId: p.pairingId }, p.expires);
    return json({ state: "WAITING", phrase: p.phrase, name: p.name, ...pairingLifetime(p.expires) }, 201);
  }
  check(proofValue(data.verifier), 400, "INVALID_PAIR_PROOF");
  const flow = registry.get(key);
  check(flow && await digest(data.verifier) === flow.challenge, 404, "PAIRING_UNAVAILABLE");
  await registry.limit("native-finish:" + key, 12);
  const p = registry.get("p:" + flow.digits);
  check(p && p.pairingId === flow.pairingId && p.loginFlow === flow.flowKey, 410, "PAIRING_UNAVAILABLE");
  if (!p.confirmed) return json({ state: "WAITING", ...pairingLifetime(p.expires) }, 202, { "Retry-After": "10" });
  const claims = { owner:p.owner, label:p.label, client:"pocket-worker-android", scopes:SCOPES, ...(!isDeviceOwner(p.owner) ? {onlyDevice:p.deviceId} : {}) };
  const refresh = await digest("native-initial|" + data.handle + "|" + data.verifier);
  const refreshKey = "r:" + await digest(refresh);
  if (flow.issued) check(registry.get(refreshKey), 410, "PAIRING_CONSUMED");
  else {
    registry.sql.exec("INSERT OR IGNORE INTO owners(id) VALUES(?)", claims.owner);
    await registry.put(refreshKey, { ...claims, client: "pocket-worker-android" }, Date.now() + 30 * DAY);
    await registry.put(key, { ...flow, issued: true }, p.expires);
  }
  return json({ state: "CONNECTED", deviceId: p.deviceId, token_type: "Bearer",
    access_token: await seal(registry.auth, "controller", claims, 3600_000), refresh_token: refresh, expires_in: 3600 });
}

export function waitingPage(p, ko) {
  const t = (en, kr) => ko ? kr : en;
  return "<h2>"+t("Confirm on your worker","공기계에서 연결을 확인하세요")+"</h2><p>"+
    t("Match this phrase, then tap the confirmation on the Android worker. This page will update.", "아래 문구가 같으면 공기계에서 ‘이 원래 폰과 연결’을 누르세요. 이 화면은 자동으로 갱신됩니다.")+
    "</p><strong id=phrase>"+p.phrase+"</strong><p><a id=check href='/oauth/pair/status'>"+t("Check now","지금 확인")+"</a></p><script src='/pair-login.js' defer></script>";
}
