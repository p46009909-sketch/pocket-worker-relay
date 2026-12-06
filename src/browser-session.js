import { DAY, SCOPES, check, digest, random, seal } from "./common.js";
import { claimForLogin, flowCookie as oauthCookie, loginPage } from "./pair-login.js";

export const WEB_CLIENT = "pocket-worker-web";
export const accessCookie = "__Host-pw_access";
const refreshCookie = "__Host-pw_refresh";
const flowCookie = "__Host-pw_login";

export function readCookie(request, name) {
  for (const item of (request.headers.get("Cookie") || "").split(";")) {
    const [key, value] = item.trim().split("=");
    if (key === name && /^[A-Za-z0-9_.-]{1,4096}$/.test(value || "")) return value;
  }
  return "";
}

function setCookie(headers, name, value, seconds) {
  headers.append("Set-Cookie", name + "=" + value + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + seconds);
}

export function sameOrigin(request) {
  check(request.headers.get("Origin") === new URL(request.url).origin, 403, "ORIGIN");
}

export async function browserSession(registry, request, url, ip, raw) {
  const headers = new Headers({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  const go = target => { headers.set("Location", target); return new Response(null, { status: 303, headers }); };
  const direct = url.pathname === "/web/pair" && request.method === "POST";
  if (direct || (url.pathname === "/web/login" && request.method === "GET")) {
    if (direct) { sameOrigin(request); check(!request.headers.has("Authorization"),403,"WEB_LOGIN_REQUIRED"); }
    await registry.limit("web-login:" + ip, 12);
    const state = random(), verifier = random(), key = random();
    const challenge=await digest(verifier), target=url.origin+"/web/callback";
    if (direct) {
      const form=new URLSearchParams(raw), flowKey=random();
      const flow={client:WEB_CLIENT,target,state,challenge,scopes:["devices.read","commands.read","commands.write"],ko:form.get("language")==="ko",webDirect:true,until:Date.now()+600000};
      try { await claimForLogin(registry,flowKey,flow,form,ip); }
      catch (e) {
        if (!["PAIRING_UNAVAILABLE","TRY_LATER"].includes(e.code)) throw e;
        return registry.page(loginPage({},flow,e.code==="TRY_LATER"?"limit":"code"),flow,e.status);
      }
      headers.append("Set-Cookie",oauthCookie(flowKey));
    }
    await registry.put("web:" + await digest(key), { state, verifier }, Date.now() + 600000);
    setCookie(headers, flowCookie, key, 600);
    if (direct) return go("/oauth/pair/status");
    const q = new URLSearchParams({ client_id: WEB_CLIENT, redirect_uri: target,
      response_type: "code", state, scope: SCOPES.join(" "), code_challenge_method: "S256", code_challenge: challenge,
      ui_locales: url.searchParams.get("lang") === "ko" ? "ko" : "en" });
    return go("/oauth/authorize?" + q);
  }
  let grant;
  let grantKey;
  if (url.pathname === "/web/callback" && request.method === "GET") {
    const loginKey = "web:" + await digest(readCookie(request, flowCookie));
    const login = registry.get(loginKey);
    check(login && login.state === url.searchParams.get("state"), 401, "OAUTH_STATE");
    grantKey = "c:" + await digest(url.searchParams.get("code") || "");
    grant = registry.get(grantKey);
    check(grant?.client === WEB_CLIENT && grant.target === url.origin + "/web/callback" &&
      grant.challenge === await digest(login.verifier), 401, "INVALID_GRANT");
    registry.drop(loginKey);
    setCookie(headers, flowCookie, "", 0);
  } else {
    check(request.method === "POST" && ["/web/refresh", "/web/logout"].includes(url.pathname), 404, "NOT_FOUND");
    sameOrigin(request);
    grantKey = "web-refresh:" + await digest(readCookie(request, refreshCookie));
    if (url.pathname === "/web/logout") {
      registry.drop(grantKey);
      for (const key of [accessCookie, refreshCookie, flowCookie]) setCookie(headers, key, "", 0);
      return new Response(null, { status: 204, headers });
    }
    grant = registry.get(grantKey);
    check(grant?.client === WEB_CLIENT, 401, "LOGIN_REQUIRED");
  }
  await issueWebSession(registry,grant,headers);
  registry.drop(grantKey);
  return url.pathname === "/web/callback" ? go(grant.webDirect ? "/control#paired" :
    grant.onlyDevice || grant.owner.startsWith("paired-device:") ? "/#paired" : "/") : new Response(null, { status: 204, headers });
}

export async function issueWebSession(registry,grant,headers) {
  const claims = {owner:grant.owner,label:grant.label,scopes:grant.scopes,client:WEB_CLIENT,
    ...(grant.onlyDevice ? {onlyDevice:grant.onlyDevice} : {}),...(grant.webDirect ? {webDirect:true} : {})};
  const next = random();
  await registry.put("web-refresh:" + await digest(next),claims,Date.now()+30*DAY);
  setCookie(headers,accessCookie,await seal(registry.auth,"controller",claims,3600000),3600);
  setCookie(headers,refreshCookie,next,30*86400);
}
