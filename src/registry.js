import { legacySetup, setup, setupRecord, validPassword } from "./setup.js";
import { workerInvite } from "./worker-invite.js";
import { pairingLifetime, refreshInvitation, startInvitation } from "./pair-invitation.js";
import { DurableObject } from "cloudflare:workers";
import { claimForLogin, deviceOwner, flowCookie as cookie, isDeviceOwner, loginPage, nativePair, waitingPage } from "./pair-login.js";
import { Usage, addUsage } from "./usage.js";
import { browserSession, WEB_CLIENT } from "./browser-session.js";
import { DAY, SCOPES, Fault, bearer, bodyText, check, digest, failure, fields, id, json, open, parse, random, seal, string, unb64 } from "./common.js";

const ISSUER = "https://auth.openai.com";
const CLIENT = "pocket-worker-android";
const PAGE_HEADERS = { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff" };
const redirect = (location, cookie) => new Response(null, { status: 302, headers: {
  Location: String(location), "Cache-Control": "no-store", ...(cookie ? { "Set-Cookie": cookie } : {}) } });
const html = content => "<!doctype html><html lang=ko><meta charset=utf-8><meta name=viewport content='width=device-width, initial-scale=1'><title>Pocket Worker</title><style>*{box-sizing:border-box}html{background:#edf2ed;color:#16372f}body{font:16px/1.55 system-ui;max-width:32rem;margin:7vh auto;padding:16px}main{background:#fff;border-radius:24px;padding:clamp(20px,5vw,36px)}h1{font-size:16px;color:#406558;margin:0 0 26px}h2{font-size:28px;line-height:1.2}label,input,button{display:block}input,button{width:100%;font:inherit;border-radius:10px;padding:12px;margin:8px 0 12px}input{border:1px solid #879e90}button{background:#195d4d;color:white;border:0;font-weight:bold}details{margin-top:22px}a,summary{color:#195d4d}#phrase{display:block;font:700 30px monospace;letter-spacing:.08em}#digits{letter-spacing:.25em}p[role=alert]{color:#97351e}</style><main><h1>Pocket Worker</h1>" + content + "</main></html>";

async function identity(token, expectedAudience, nonce) {
  try {
    const [h, b, s] = token.split(".");
    const header = JSON.parse(new TextDecoder().decode(unb64(h)));
    const claims = JSON.parse(new TextDecoder().decode(unb64(b)));
    check(header.alg === "RS256" && typeof header.kid === "string", 401, "BAD_ID_TOKEN");
    const keys = await (await fetch(ISSUER + "/.well-known/jwks.json")).json();
    const jwk = keys.keys.find(k => k.kid === header.kid && k.kty === "RSA");
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64(s), new TextEncoder().encode(h + "." + b));
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    check(valid && claims.iss === ISSUER && claims.nonce === nonce && typeof claims.sub === "string" &&
      audiences.includes(expectedAudience) && (audiences.length === 1 || claims.azp === expectedAudience) &&
      Number.isFinite(claims.exp) && claims.exp * 1000 > Date.now(), 401, "BAD_ID_TOKEN");
    return { owner: await digest(ISSUER + "|" + claims.sub), label: String(claims.name || "ChatGPT 사용자").slice(0, 80) };
  } catch { throw new Fault(401, "IDENTITY_VERIFICATION_FAILED"); }
}

export class Registry extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.meter = new Usage(ctx.storage);
    this.sql = this.meter.sql;
    this.auth = { ...env, getKeyBox: () => setupRecord(this)?.box };
    this.sql.exec("CREATE TABLE IF NOT EXISTS owners(id TEXT PRIMARY KEY)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS temp(k TEXT PRIMARY KEY,v TEXT NOT NULL,due INTEGER NOT NULL)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS temp_due ON temp(due)");
  }

  get(k) {
    const row = this.sql.exec("SELECT v FROM temp WHERE k=? AND due>?", k, Date.now()).toArray()[0];
    return row ? JSON.parse(row.v) : null;
  }
  drop(k) { this.sql.exec("DELETE FROM temp WHERE k=?", k); }

  async scheduleExpiry(due) {
    const a = await this.ctx.storage.getAlarm();
    if (a === null || due < a) await this.meter.setAlarm(due);
  }
  writeTemp(k, value, due) {
    this.sql.exec("INSERT OR REPLACE INTO temp VALUES (?,?,?)", k, JSON.stringify(value), due);
  }
  async put(k, value, due) {
    await this.scheduleExpiry(due);
    this.writeTemp(k, value, due);
  }

  async alarm() {
    await this.ctx.blockConcurrencyWhile(() => this.meter.event("alarm_invocations", async () => {
    this.sql.exec("DELETE FROM temp WHERE k IN (SELECT k FROM temp WHERE due<=? ORDER BY due LIMIT 128)", Date.now());
    const first = this.sql.exec("SELECT due FROM temp ORDER BY due LIMIT 1").toArray()[0];
    if (first) await this.meter.setAlarm(Math.max(Date.now() + 1000, first.due));
    }));
  }

  async limit(key, count) {
    const bucket = Math.floor(Date.now() / 60_000);
    const k = "rate:" + bucket + ":" + await digest(key);
    const hits = this.get(k) || 0;
    check(hits < count, 429, "TRY_LATER");
    await this.put(k, hits + 1, (bucket + 1) * 60_000);
  }

  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (url.pathname==="/internal/key-box") {
        const box=setupRecord(this)?.box;
        return json(box||{},box?200:503);
      }
      if (url.pathname==="/internal/setup-state") return json({ready:!!(legacySetup(this.env)||setupRecord(this)),canSetup:this.env.SETUP_CODE?.length>=20});
      if (url.pathname === "/internal/count-rejected") return this.ctx.blockConcurrencyWhile(() => this.meter.event("daily_requests", () => json({})));
      if (url.pathname === "/admin/usage") {
        const after = url.searchParams.get("after") || "";
        const all = this.sql.exec("SELECT id FROM owners WHERE id>? ORDER BY id LIMIT 21", after).toArray();
        const total = this.meter.snapshot();
        if (after) for (const k of Object.keys(total)) if (k !== "day") total[k] = 0;
        const batch = all.slice(0,20);
        for (const owner of batch) {
          const res = await this.env.OWNERS.getByName(owner.id).fetch("https://relay.internal/internal/usage");
          addUsage(total, await res.json());
        }
        return json({ ...total, nextCursor: all.length > 20 ? batch.at(-1).id : null });
      }
      const raw = request.method === "POST" ? await bodyText(request, 12_288) : "";
      return await this.ctx.blockConcurrencyWhile(() => this.meter.event("daily_requests", async () => {
        try {
          const url = new URL(request.url), path = url.pathname;
          const ip = request.headers.get("X-Peer") || "local";
          if (path==="/setup") return await setup(this,request,url,raw,ip);
          if (path==="/web/worker-invites" || path==="/device/register") return await workerInvite(this,request,url,raw,ip);
          if (path.startsWith("/web/")) return await browserSession(this, request, url, ip, raw);
          if (path === "/setup/gpt") {
            if (request.method === "GET") return new Response(html("<p>GPT 편집기에서 표시한 콜백 주소를 이 Relay에 등록합니다.</p><form method=post><label>개인 Relay 연결 키<input name=key type=password required></label><label>GPT 콜백 URL<input name=callback type=url required></label><button>콜백 등록</button></form>"),{headers:PAGE_HEADERS});
            check(request.method === "POST" && request.headers.get("Origin") === url.origin,403,"ORIGIN");
            await this.limit("gpt-setup:" + ip,5);
            const form = new URLSearchParams(raw);
            check(await validPassword(this,form.get("key")),401,"LOGIN_FAILED");
            const target = form.get("callback") || "";
            check(/^https:\/\/(?:chatgpt\.com|chat\.openai\.com)\/aip\/g-[a-zA-Z0-9_-]{1,100}\/oauth\/callback$/.test(target),400,"INVALID_GPT_CALLBACK");
            this.sql.exec("INSERT OR REPLACE INTO settings VALUES('gpt_callback',?)",target);
            return new Response(html("<p>GPT 콜백을 등록했습니다. GPT 편집기로 돌아가세요.</p>"),{headers:PAGE_HEADERS});
          }
          if (path.startsWith("/oauth/")) return await this.oauth(request, url, new URLSearchParams(raw), ip);
          const data = raw ? parse(raw) : {};
          if (request.method === "POST" && ["/controller/pairings/native/start", "/controller/pairings/native/finish"].includes(path)) {
            return await nativePair(this, path.endsWith("/start") ? "start" : "finish", data, ip);
          }
          if (path === "/device/pairings" && request.method === "POST") {
            fields(data, ["name"]);
            await this.limit("start:" + ip, 5);
            let bound;
            if (request.headers.has("Authorization")) {
              const peer = await open(this.auth, "worker", bearer(request));
              {
                const valid = await this.env.OWNERS.getByName(peer.owner).fetch("https://relay.internal/internal/check-device",
                  { method:"POST", body:JSON.stringify(peer) });
                check(valid.ok, 401, "DEVICE_REVOKED");
                bound = peer;
              }
            }
            return await startInvitation(this, string(data.name, 80), bound);
          }
          if (path === "/controller/pairings/claim" && request.method === "POST") {
            const owner = await open(this.auth, "controller", bearer(request));
            check(!owner.webDirect,403,"DIRECT_SESSION_REQUIRED");
            check(owner.scopes.includes("commands.write"), 403, "SCOPE");
            await this.limit("claim:" + ip, 6);
            await this.limit("owner:" + owner.owner, 6);
            fields(data, ["code", "ticket"]);
            const value = string(data.ticket || data.code, 100), code = value.split(".")[0];
            check(data.ticket ? !data.code : /^\d{6}$/.test(value), 404, "PAIRING_UNAVAILABLE");
            const p = this.get("p:" + code);
            check(/^\d{6}$/.test(code) && p && (!data.ticket || await digest(value) === p.ticket) &&
              (!owner.onlyDevice || owner.onlyDevice===p.deviceId) && (!p.bound && !isDeviceOwner(owner.owner) || owner.owner === (p.boundOwner || deviceOwner(p.deviceId))) &&
              (!p.owner || p.owner === owner.owner && !p.loginFlow), 404, "PAIRING_UNAVAILABLE");
            if (!p.owner) {
              Object.assign(p, { owner: owner.owner, label: owner.label, phrase: random().slice(0, 8) });
              await this.put("p:" + code, p, p.expires);
            }
            return json({ deviceId: p.deviceId, name: p.name, phrase: p.phrase, ...pairingLifetime(p.expires) });
          }
          if (path.startsWith("/device/pairings/")) {
            const [, , , pairingId, op] = path.split("/"), code = pairingId.split(".")[0];
            if (op === "refresh" && request.method === "POST") {
              fields(data, []);
              return await refreshInvitation(this, pairingId, bearer(request), ip);
            }
            const p = this.get("p:" + code);
            check(p && p.pairingId === pairingId && await digest(bearer(request)) === p.proof, 404, "PAIRING_UNAVAILABLE");
            if (!op && request.method === "GET") return json({ state: p.owner ? "CLAIMED" : "WAITING", phrase: p.phrase, owner: p.label, ...pairingLifetime(p.expires) });
            check(op === "confirm" && request.method === "POST" && p.owner, 409, "PAIRING_NOT_CLAIMED");
            const peer = { owner: p.owner, deviceId: p.deviceId, generation: p.generation };
            if (!p.confirmed) {
              if (p.bound) {
                const valid = await this.env.OWNERS.getByName(p.owner).fetch("https://relay.internal/internal/check-device",
                  { method: "POST", body: JSON.stringify(peer) });
                check(valid.ok, 401, "DEVICE_REVOKED");
              }
              const res = await this.env.OWNERS.getByName(p.owner).fetch("https://relay.internal/internal/enroll",
                { method: "POST", body: JSON.stringify({ ...peer, name: p.name }) });
              check(res.ok, 503, "ENROLLMENT_FAILED");
              p.confirmed = true;
              await this.put("p:" + code, p, p.expires);
            }
            return json({ ...peer, access_token: await seal(this.auth, "worker", peer, 3600_000),
              refresh_token: await seal(this.auth, "device-refresh", peer, 30 * DAY), expires_in: 3600 });
          }
          if (path === "/device/token" && request.method === "POST") {
            const t = await open(this.auth, "device-refresh", bearer(request));
            const peer = { owner: t.owner, deviceId: t.deviceId, generation: t.generation };
            const valid = await this.env.OWNERS.getByName(t.owner).fetch("https://relay.internal/internal/check-device",
              { method: "POST", body: JSON.stringify(peer) });
            check(valid.ok, 401, "DEVICE_REVOKED");
            return json({ access_token: await seal(this.auth, "worker", peer, 3600_000),
              refresh_token: await seal(this.auth, "device-refresh", peer, 30 * DAY), expires_in: 3600 });
          }
          throw new Fault(404, "NOT_FOUND");
        } catch (e) { return failure(e); }
      }));
    } catch (e) { return failure(e); }
  }

  page(content, flow, status = 200, headers = {}) {
    return new Response(html(content).replace("<html lang=ko>",flow.ko ? "<html lang=ko>" : "<html lang=en>"), { status, headers: { ...PAGE_HEADERS, "Content-Security-Policy": PAGE_HEADERS["Content-Security-Policy"].replace("form-action 'self'", flow.target ? "form-action 'self' " + new URL(flow.target).origin : "form-action 'self'"), ...headers } });
  }

  async oauth(request, url, form, ip) {
    const path = url.pathname, cfg = this.auth;
    if (path === "/oauth/authorize" && request.method === "GET") {
      await this.limit("authorize:" + ip, 12);
      const q = url.searchParams, client = q.get("client_id"), target = q.get("redirect_uri");
      const native = client === CLIENT;
      const gptCallback = this.sql.exec("SELECT v FROM settings WHERE k='gpt_callback'").toArray()[0]?.v || cfg.GPT_REDIRECT_URI;
      const browser = client === WEB_CLIENT;
      check(browser ? target === url.origin + "/web/callback" : native ? /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/relay-callback$/.test(target) :
        client && client === cfg.GPT_CLIENT_ID && target === gptCallback && target?.startsWith("https://"), 400, "CLIENT_OR_REDIRECT");
      const challenge = q.get("code_challenge");
      check(q.get("response_type") === "code" && q.get("state") && (!(native || browser) || challenge) &&
        (!challenge || (q.get("code_challenge_method") === "S256" && /^[\w-]{43}$/.test(challenge))), 400, "OAUTH_REQUEST");
      const scopes = (q.get("scope") || SCOPES.join(" ")).split(" ").filter(Boolean);
      check(scopes.length && scopes.every(x => SCOPES.includes(x)), 400, "INVALID_SCOPE");
      const key = random(), flow = { client, target, scopes, state: string(q.get("state"), 1024), challenge, nonce: random(), verifier: random(), until: Date.now() + 600_000 };
      flow.ko = (q.get("ui_locales") || request.headers.get("Accept-Language") || "en").toLowerCase().startsWith("ko");
      await this.put("f:" + key, flow, flow.until);
      return this.page(loginPage(cfg, flow), flow, 200, { "Set-Cookie": cookie(key) });
    }
    if (path === "/oauth/token" && request.method === "POST") {
      const basic = request.headers.get("Authorization") || "";
      let client = form.get("client_id"), secret = form.get("client_secret");
      if (basic.startsWith("Basic ")) {
        try { const pair = atob(basic.slice(6)); const cut = pair.indexOf(":"); client = decodeURIComponent(pair.slice(0, cut)); secret = decodeURIComponent(pair.slice(cut + 1)); }
        catch { throw new Fault(401, "CLIENT_AUTH"); }
      }
      check(client === CLIENT || (client && client === cfg.GPT_CLIENT_ID && cfg.GPT_CLIENT_SECRET &&
        await digest(secret || "") === await digest(cfg.GPT_CLIENT_SECRET)), 401, "CLIENT_AUTH");
      const refresh = form.get("grant_type") === "refresh_token";
      check(refresh || form.get("grant_type") === "authorization_code", 400, "UNSUPPORTED_GRANT");
      const k = (refresh ? "r:" : "c:") + await digest(string(form.get(refresh ? "refresh_token" : "code"), 512));
      const grant = this.get(k);
      check(grant && grant.client === client, 401, "INVALID_GRANT");
      if (!refresh) {
        check(grant.target === form.get("redirect_uri") && (!grant.challenge ||
          await digest(string(form.get("code_verifier"), 128, 43)) === grant.challenge), 401, "INVALID_GRANT");
      }
      const next = random();
      const claims = { owner: grant.owner, label: grant.label, client, scopes: grant.scopes, ...(grant.onlyDevice ? {onlyDevice:grant.onlyDevice} : {}) };
      const access = await seal(cfg, "controller", claims, 3600_000);
      await this.put("r:" + await digest(next), { ...claims, client }, Date.now() + 30 * DAY);
      this.drop(k);
      return json({ token_type: "Bearer", access_token: access, refresh_token: next, expires_in: 3600, scope: grant.scopes.join(" ") });
    }
    const key = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)pw_flow=([\w-]+)/)?.[1];
    const flow = this.get("f:" + key);
    if (!flow && (request.headers.get("Accept") || "").includes("text/html")) {
      return new Response(html("<p>로그인 화면의 유효 시간이 지났습니다. 웹에서는 아래에서 로그인을 다시 시작하세요. 앱에서 열었다면 해당 앱에서 연결을 다시 시작하세요.</p><p>This sign-in page expired. Open a fresh sign-in below for the web controller, or restart the connection from the app that opened this page.</p><a href='/web/login'>다시 로그인 · Restart web sign-in</a>"), { status:410, headers:PAGE_HEADERS });
    }
    check(flow, 400, "OAUTH_FLOW_EXPIRED");
    if (path === "/oauth/identity" && request.method === "GET") {
      check(cfg.OPENAI_IDENTITY_CLIENT_ID, 503, "IDENTITY_NOT_CONFIGURED");
      const auth = new URL(ISSUER + "/api/accounts/authorize");
      auth.search = new URLSearchParams({ client_id: cfg.OPENAI_IDENTITY_CLIENT_ID, redirect_uri: url.origin + "/oauth/callback",
        response_type: "code", scope: "openid profile email", state: key, nonce: flow.nonce,
        code_challenge: await digest(flow.verifier), code_challenge_method: "S256" });
      return redirect(auth);
    }
    let owner;
    if (path === "/oauth/pair" && request.method === "POST") {
      check(request.headers.get("Origin") === url.origin, 403, "ORIGIN");
      try { await claimForLogin(this, key, flow, form, ip); }
      catch (e) {
        if (e.code !== "PAIRING_UNAVAILABLE" && e.code !== "TRY_LATER") throw e;
        return this.page(loginPage(cfg, flow, e.code === "TRY_LATER" ? "limit" : "code"), flow, e.status);
      }
      return redirect("/oauth/pair/status");
    } else if (path === "/oauth/pair/status" && request.method === "GET") {
      const p = this.get("p:" + flow.pair);
      if (!p || p.loginFlow !== key) return this.page(loginPage(cfg, flow, "code"), flow, 410);
      if (!p.confirmed) return this.page(waitingPage(p, flow.ko), flow);
      owner = { owner: p.owner, label: p.label, ...(flow.webDirect || !isDeviceOwner(p.owner) ? {onlyDevice:p.deviceId} : {}) };
    } else if (path === "/oauth/owner" && request.method === "POST") {
      check(request.headers.get("Origin") === url.origin, 403, "ORIGIN");
      await this.limit("owner-login:" + ip, 5);
      if (!await validPassword(this,form.get("key"))) {
        return this.page(loginPage(cfg, flow, "key"), flow, 401);
      }
      owner = { owner: "self-host-owner", label: "Relay 소유자" };
    } else if (path === "/oauth/callback" && request.method === "GET") {
      check(url.searchParams.get("state") === key && url.searchParams.has("code"), 400, "OAUTH_STATE");
      const body = new URLSearchParams({ grant_type: "authorization_code", code: url.searchParams.get("code"),
        code_verifier: flow.verifier, client_id: cfg.OPENAI_IDENTITY_CLIENT_ID, redirect_uri: url.origin + path });
      if (cfg.OPENAI_IDENTITY_CLIENT_SECRET) body.set("client_secret", cfg.OPENAI_IDENTITY_CLIENT_SECRET);
      const response = await fetch(ISSUER + "/api/accounts/oauth/token", { method: "POST", body });
      check(response.ok, 401, "IDENTITY_LOGIN_FAILED");
      owner = await identity((await response.json()).id_token, cfg.OPENAI_IDENTITY_CLIENT_ID, flow.nonce);
    } else throw new Fault(404, "NOT_FOUND");
    const code = random();
    this.sql.exec("INSERT OR IGNORE INTO owners(id) VALUES(?)", owner.owner);
    await this.put("c:" + await digest(code), { ...owner, client: flow.client, target: flow.target, ...(flow.webDirect ? {webDirect:true} : {}),
      challenge: flow.challenge, scopes: flow.scopes }, Date.now() + 90_000);
    this.drop("f:" + key);
    const target = new URL(flow.target);
    target.searchParams.set("code", code);
    target.searchParams.set("state", flow.state);
    return redirect(target, cookie(""));
  }
}
