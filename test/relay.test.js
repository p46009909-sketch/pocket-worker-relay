import test from "node:test";
import { on, once } from "node:events";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import WebSocket from "ws";
import { utcDay } from "../src/usage.js";
import { DAY, open as verifyToken } from "../src/common.js";

const random = () => randomBytes(32).toString("base64url");
const sha = text => createHash("sha256").update(text).digest("base64url");
async function port() {
  const s = createServer();
  await new Promise(done => s.listen(0, "127.0.0.1", done));
  const n = s.address().port;
  await new Promise(done => s.close(done));
  return n;
}

test("UTC day changes at 09:00 in Korea", () => {
  assert.equal(utcDay(Date.parse("2026-12-05T08:59:59+09:00")), "2026-12-04");
  assert.equal(utcDay(Date.parse("2026-12-05T09:00:00+09:00")), "2026-12-05");
});

test("local Wrangler relay", { timeout: 150000 }, async t => {
  const p = await port(), inspector = await port(), base = "http://127.0.0.1:" + p;
  const admin = random(), setup = random(), gptSecret = random(), signing = random(), temp = await mkdtemp(join(tmpdir(), "pocket-worker-"));
  const cli = spawn(process.execPath, [resolve("node_modules/wrangler/bin/wrangler.js"), "dev", "--local",
    "--config", "test/wrangler.jsonc", "--ip","127.0.0.1","--port",String(p),"--inspector-port",String(inspector),
    "--persist-to",temp,"--var","RELAY_SIGNING_KEY:" + signing,"--var","USAGE_ADMIN_KEY:" + admin,"--var","OWNER_SETUP_KEY:" + setup,
    "--var","GPT_CLIENT_ID:gpt-test","--var","GPT_CLIENT_SECRET:"+gptSecret],
    { windowsHide:true, env:{ ...process.env, WRANGLER_SEND_METRICS:"false", CI:"true" }, stdio:["ignore","pipe","pipe"] });
  let log = "";
  cli.stdout.on("data", x => { log = (log + x).slice(-4000); });
  cli.stderr.on("data", x => { log = (log + x).slice(-4000); });
  t.after(() => {
    if (cli.exitCode !== null) return;
    if (process.platform === "win32") { try { execFileSync("taskkill", ["/PID",String(cli.pid),"/T","/F"], {stdio:"ignore",windowsHide:true}); } catch {} }
    else cli.kill("SIGTERM");
  });
  let ready = false;
  for (let i = 0; i < 100 && cli.exitCode === null; i++) {
    try { if ((await fetch(base + "/_test/ready")).ok) { ready = true; break; } } catch {}
    await pause(250);
  }
  assert.ok(ready, log.replace(/(RELAY_SIGNING_KEY|OWNER_SETUP_KEY|USAGE_ADMIN_KEY)[^\n]*/g, "[binding]"));
  const req = (path, token, data, method) => fetch(base + path, { signal:AbortSignal.timeout(7000), method: method || (data === undefined ? "GET" : "POST"),
    headers: { ...(token ? {Authorization:"Bearer " + token} : {}), "Content-Type":"application/json" },
    body: data === undefined ? undefined : JSON.stringify(data) }).catch(e => { throw Error("HTTP " + path + " " + e.name + ": " + e.message); });
  const result = async (response, expected = 200) => { const r = await response; const body = await r.json(); assert.equal(r.status,expected,JSON.stringify(body)); return body; };
  let token, device, peer, socket, next, command, goal, adminJar, gptToken;

  await t.test("native OAuth PKCE, one-use grant, two-sided pairing and authenticated upgrade", async () => {
    const verifier = random(), redirect = "http://127.0.0.1:14551/relay-callback";
    const q = new URLSearchParams({client_id:"pocket-worker-android",response_type:"code",state:"test-state",redirect_uri:redirect,
      code_challenge:sha(verifier),code_challenge_method:"S256"});
    const form = await fetch(base + "/oauth/authorize?" + q);
    assert.equal(form.status,200);
    const cookies = form.headers.get("set-cookie").split(";")[0];
    const decision = await fetch(base + "/oauth/owner", {method:"POST",headers:{ Cookie:cookies, Origin:base },body:new URLSearchParams({key:setup}), redirect:"manual"});
    assert.equal(decision.status,302);
    const callback = new URL(decision.headers.get("location"));
    assert.equal(callback.searchParams.get("state"),"test-state");
    const grant = new URLSearchParams({grant_type:"authorization_code",client_id:"pocket-worker-android",
      code:callback.searchParams.get("code"),redirect_uri:redirect,code_verifier:verifier});
    token = (await result(fetch(base + "/oauth/token",{method:"POST",body:grant}))).access_token;
    assert.equal((await fetch(base + "/oauth/token",{method:"POST",body:grant})).status,401);
    const pair = await result(req("/device/pairings",null,{name:"Test phone"}),201);
    const claim = await result(req("/controller/pairings/claim",token,{ticket:pair.ticket}));
    const proof = await result(req("/device/pairings/" + pair.pairingId,pair.secret));
    assert.equal(proof.phrase,claim.phrase);
    peer = await result(req("/device/pairings/" + pair.pairingId + "/confirm",pair.secret,{}));
    device = peer.deviceId;
    assert.equal((await req("/v1/devices",peer.access_token)).status,401);
    socket = new WebSocket(base.replace("http:","ws:") + "/v1/worker/socket",{headers:{Authorization:"Bearer " + peer.access_token}});
    const waiting = [], frames = [];
    socket.on("message", raw => { const x = String(raw); const value = x === "pong" ? x : JSON.parse(x); if (waiting.length) waiting.shift()(value); else frames.push(value); });
    next = () => frames.length ? Promise.resolve(frames.shift()) : new Promise((ok,fail) => {
      const timeout = setTimeout(() => fail(Error("frame timeout")),5000);
      waiting.push(v => { clearTimeout(timeout); ok(v); });
    });
    await new Promise((ok,fail) => { socket.once("open",ok); socket.once("error",fail); });
    t.after(() => socket.terminate());
    assert.equal((await result(req("/v1/devices",token))).devices[0].online,true);
  });
  if (!socket || socket.readyState !== 1) return;
  await t.test("PWA assets, HttpOnly PKCE login, same-origin mutations, worker and owner dashboard scopes", async () => {
    const home=await fetch(base+"/");
    assert.match(await home.text(),/apple-touch-icon/);
    assert.equal((await (await fetch(base+"/manifest.json")).json()).display,"standalone");
    const start=await fetch(base+"/web/login?lang=en",{redirect:"manual"});
    assert.equal(start.status,303);
    const flow=start.headers.getSetCookie()[0].split(";")[0];
    const auth=await fetch(new URL(start.headers.get("location"),base));
    assert.match(await auth.text(),/Personal relay key/);
    const owner=await fetch(base+"/oauth/owner",{method:"POST",redirect:"manual",headers:{Origin:base,Cookie:auth.headers.getSetCookie()[0].split(";")[0]},body:new URLSearchParams({key:setup})});
    const cb=await fetch(owner.headers.get("location"),{redirect:"manual",headers:{Cookie:flow}});
    assert.equal(cb.status,303);
    const cookies=cb.headers.getSetCookie().filter(c=>c.includes("__Host-pw_access=")||c.includes("__Host-pw_refresh="));
    assert.equal(cookies.length,2);
    for (const c of cookies) assert.match(c,/Secure; HttpOnly; SameSite=Lax/);
    const jar=cookies.map(c=>c.split(";")[0]).join("; ");
    adminJar=jar;
    const status=await result(fetch(base+"/status",{headers:{Cookie:jar}}));
    assert.equal(status.devices[0].connection,"online");
    assert.equal(status.can_manage_delegates,true);
    assert.equal(status.devices[0].supports_direct_control,false);
    assert.ok(status.reset_at_utc.endsWith("T00:00:00.000Z"));
    assert.equal(status.limits.daily_sqlite_writes,100000);
    const own=await result(fetch(base+"/status",{headers:{Authorization:"Bearer "+peer.access_token,"X-Pocket-Role":"worker","X-Can-Manage-Delegates":"1"}}));
    assert.equal(own.can_manage_delegates,false);
    const personal=await result(fetch(base+"/status",{headers:{Authorization:"Bearer "+token,"X-Can-Manage-Delegates":"1"}}));
    assert.equal(personal.can_manage_delegates,false);
    assert.deepEqual(own.devices.map(d=>d.deviceId),[device]);
    const alien=(await result(req("/_test/other-owner"))).token;
    assert.deepEqual((await result(req("/status",alien))).devices,[]);
    assert.equal((await fetch(base+"/v1/commands",{method:"POST",headers:{Cookie:jar,Origin:"https://invalid.example"},body:"{}"})).status,403);
    assert.equal((await fetch(base+"/web/refresh",{method:"POST",headers:{Cookie:jar,Origin:base}})).status,204);
    assert.equal((await fetch(base+"/web/refresh",{method:"POST",headers:{Cookie:jar,Origin:base}})).status,401);
  });
  await t.test("Custom GPT confidential client, exact redirect and scoped bearer", async () => {
    const callback="https://chatgpt.com/aip/g-localfixture/oauth/callback";
    const form=new URLSearchParams({key:setup,callback});
    assert.equal((await fetch(base+"/setup/gpt",{method:"POST",headers:{Origin:base},body:form})).status,200);
    const q=new URLSearchParams({client_id:"gpt-test",redirect_uri:callback,response_type:"code",scope:"devices.read",state:"nonce"});
    const auth=await fetch(base+"/oauth/authorize?"+q);
    assert.equal(auth.status,200);
    const ok=await fetch(base+"/oauth/owner",{method:"POST",headers:{Origin:base,Cookie:auth.headers.get("set-cookie").split(";")[0]},
      body:new URLSearchParams({key:setup}),redirect:"manual"});
    const location=new URL(ok.headers.get("location"));
    assert.equal(location.origin+location.pathname,callback);
    const grant=await result(fetch(base+"/oauth/token",{method:"POST",headers:{Authorization:"Basic "+Buffer.from("gpt-test:"+gptSecret).toString("base64")},
      body:new URLSearchParams({grant_type:"authorization_code",code:location.searchParams.get("code"),redirect_uri:callback})}));
    assert.equal((await result(req("/v1/devices",grant.access_token))).devices.length,1);
    assert.equal((await req("/v1/commands",grant.access_token,{})).status,403);
    gptToken=grant.access_token;
    q.set("redirect_uri","https://example.org/callback");
    assert.equal((await fetch(base+"/oauth/authorize?"+q)).status,400);
  });
  await t.test("live screen pairs one personal viewer, forwards video negotiation once and closes with the peer",async()=>{
    const wsOrigin=base.replace("http:","ws:");
    function endpoint(path,headers) {
      const ws=new WebSocket(wsOrigin+path,{headers});
      const frames=[];
      ws.on("message",data=>frames.push(JSON.parse(data)));
      ws.on("error",()=>{});
      t.after(()=>ws.terminate());
      async function next() {
        for(let i=0;i<120;i++) { if(frames.length) return frames.shift();await pause(25); }
        throw Error("Screen signal timeout");
      }
      return {ws,next};
    }
    async function rejected(path,headers,code) {
      const socket=new WebSocket(wsOrigin+path,{headers});
      socket.on("error",()=>{});
      await new Promise((done,fail)=>{
        socket.once("unexpected-response",(request,response)=>{response.resume();request.destroy();try{assert.equal(response.statusCode,code);done();}catch(e){fail(e);}});
        socket.once("open",()=>{socket.terminate();fail(Error("Unexpected mirror access"));});
      });
    }
    const route="/v1/controller/mirror?device="+device;
    const personal={Cookie:adminJar,Origin:base};
    await rejected(route,{Cookie:adminJar,Origin:"https://else.example"},403);
    await rejected(route,{},401);
    await rejected(route,{Authorization:"Bearer "+gptToken},403);
    await rejected("/v1/controller/mirror?device="+randomUUID(),personal,403);
    const viewer=endpoint(route,{Authorization:"Bearer "+token});
    assert.equal((await viewer.next()).type,"waiting");
    await rejected(route,personal,409);
    const sender=endpoint("/v1/worker/mirror",{Authorization:"Bearer "+peer.access_token});
    assert.equal((await sender.next()).type,"ready");
    const ready=await viewer.next();
    assert.equal(ready.type,"ready");
    assert.ok(ready.iceServers[0].urls[0].startsWith("stun:"));
    const sdp="v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fingerprint:sha-256 fixture\r\na=sendonly\r\n";
    sender.ws.send(JSON.stringify({type:"offer",sdp}));
    assert.equal((await viewer.next()).sdp,sdp);
    const answer=sdp.replace("sendonly","recvonly");
    viewer.ws.send(JSON.stringify({type:"answer",sdp:answer}));
    assert.equal((await sender.next()).sdp,answer);
    const closed=new Promise(done=>sender.ws.once("close",done));
    viewer.ws.close(1000,"done");
    assert.equal(await closed,1000);
  });
  await t.test("text ping auto-response bypasses message handler and SQLite writes", async () => {
    const before = await result(req("/v1/usage",token));
    for (let i=0; i<20; i++) { socket.send("ping"); assert.equal(await next(),"pong"); }
    const after = await result(req("/v1/usage",token));
    assert.deepEqual(after,before);
  });
  await t.test("deduplication, metered GPT attempts, bounded payloads and one-shot approval", async () => {
    goal = { deviceId:device, requestId:randomUUID(), goal:"테스트 화면에서 상품 이름을 읽어줘", language:"ko" };
    command = (await result(req("/v1/commands",token,goal),202)).commandId;
    const received=await next();assert.equal(received.type,"COMMAND");assert.equal(received.language,"ko");
    const other=(await result(req("/_test/other-owner"))).token;
    assert.deepEqual((await result(req("/v1/devices",other))).devices,[]);
    assert.equal((await req("/v1/commands/"+command,other)).status,404);
    assert.equal((await result(req("/v1/commands",token,goal),202)).commandId,command);
    const at = await result(req("/v1/usage",token));
    await result(req("/v1/commands/" + command,token));
    const poll = await result(req("/v1/usage",token));
    assert.equal(poll.daily_requests - at.daily_requests,1);
    assert.equal(poll.daily_sqlite_writes - at.daily_sqlite_writes,1);
    const callId = randomUUID();
    for (let i=0;i<2;i++) {
      socket.send(JSON.stringify({type:"MODEL_CALL",commandId:command,callId}));
      assert.equal((await next()).type,"MODEL_CALL_ACK");
    }
    assert.equal((await result(req("/v1/usage",token))).daily_gpt_calls - at.daily_gpt_calls,1);
    socket.send(JSON.stringify({type:"REPORT",screenshot:"x".repeat(25000)}));
    assert.equal((await next()).code,"FRAME_SIZE");
    socket.send(JSON.stringify({type:"REPORT",uiTree:[{}]}));
    assert.equal((await next()).code,"INVALID_FIELDS");
    const gate = {approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"a".repeat(64),summary:"테스트 상품 100원"};
    function report(seq,state,extra={}) { socket.send(JSON.stringify({type:"REPORT",commandId:command,seq,step:1,state,summary:state,...extra})); }
    report(1,"PENDING_APPROVAL",{display_status:"결제 전 확인",pending:{...gate,button_label:"100원 결제"}}); assert.equal((await next()).type,"ACK");
    const gated=await result(req("/v1/commands/"+command,token));
    assert.equal(Date.parse(gated.pendingApproval.expiresAt)-Date.parse(gated.updatedAt),180000);
    assert.equal(gated.pendingApproval.button_label,"100원 결제");
    assert.equal(gated.history.at(-1).display_status,"결제 전 확인");
    report(2,"DONE",{result:"skip"}); assert.equal((await next()).code,"HUMAN_RESPONSE_REQUIRED");
    const path = "/v1/commands/" + command + "/approvals/" + gate.approvalId;
    const answer = {decision:"APPROVE",observationId:gate.observationId,actionDigest:gate.actionDigest};
    assert.equal((await req(path,token,{...answer,actionDigest:"b".repeat(64)})).status,409);
    await result(req(path,token,answer),202); assert.equal((await next()).type,"APPROVAL_DECISION");
    await result(req(path,token,answer),202);
    report(2,"DONE",{result:"확인 완료"}); assert.equal((await next()).type,"ACK");
    const status = await result(req("/v1/commands/" + command,token));
    assert.equal(status.result,"확인 완료");
    const stored = await result(req("/_test/inspect?id=" + command));
    assert.equal(stored.due - JSON.parse(stored.data).updated,86_400_000);
    const totals = await result(req("/admin/usage",admin));
    assert.equal(totals.daily_gpt_calls,1); assert.ok(totals.daily_requests > poll.daily_requests);
  });
  await t.test("approval alarm stops the worker, removes the card and rejects late decisions", async () => {
    const id=(await result(req("/v1/commands",token,{...goal,requestId:randomUUID()}),202)).commandId;
    assert.equal((await next()).type,"COMMAND");
    const pending={approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"d".repeat(64),summary:"Test purchase",button_label:"Buy"};
    socket.send(JSON.stringify({type:"REPORT",commandId:id,seq:1,state:"PENDING_APPROVAL",step:1,summary:"Review",pending}));
    assert.equal((await next()).type,"ACK");
    await result(req("/_test/age-approval?id="+id));
    const stop=await next();assert.equal(stop.reason,"APPROVAL_EXPIRED");
    const expired=await result(req("/v1/commands/"+id,token));
    assert.equal(expired.state,"EXPIRED");assert.equal(expired.pendingApproval,undefined);
    assert.equal((await req("/v1/commands/"+id+"/approvals/"+pending.approvalId,token,{decision:"APPROVE",observationId:pending.observationId,actionDigest:pending.actionDigest})).status,410);
  });
  await t.test("actual alarm expires active job and deletes terminal job, history and request ID", async () => {
    async function ageAndWait(job, predicate) {
      await result(req("/_test/age?id=" + job));
      for (let i=0; i<40; i++) { await pause(250); const r = await result(req("/_test/inspect?id=" + job)); if (predicate(r)) return; }
      assert.fail("alarm did not run");
    }
    await ageAndWait(command,r => !r.data);
    const active = (await result(req("/v1/commands",token,{...goal,requestId:randomUUID()}),202)).commandId;
    assert.equal((await next()).type,"COMMAND");
    await ageAndWait(active,r => r.data && JSON.parse(r.data).state === "EXPIRED");
    await ageAndWait(active,r => !r.data);
    assert.ok((await result(req("/v1/usage",token))).alarm_invocations >= 3);
  });
  await t.test("SQLite counters begin at zero at UTC midnight without waking idle objects", async () => {
    const {yesterday,reset,today} = await result(req("/_test/midnight"));
    assert.equal(yesterday.daily_gpt_calls,1);
    assert.deepEqual([reset.daily_requests,reset.daily_sqlite_writes,reset.daily_gpt_calls],[0,0,0]);
    assert.deepEqual([today.daily_requests,today.daily_sqlite_writes,today.daily_gpt_calls],[1,1,0]);
    assert.notEqual(yesterday.day,today.day);
  });

  await t.test("code sign-in requires physical confirmation and only grants the paired device", async () => {
    const worker = await result(req("/device/pairings",null,{name:"Code-only phone"}),201);
    const verifier=random(), native="http://127.0.0.1:18544/relay-callback";
    const params=new URLSearchParams({client_id:"pocket-worker-android",response_type:"code",state:"code-state",redirect_uri:native,
      code_challenge:sha(verifier),code_challenge_method:"S256",ui_locales:"ko"});
    async function begin() {
      const form=await fetch(base+"/oauth/authorize?"+params);
      assert.match(await form.text(),/공기계 페어링 코드/);
      return {Origin:base,Cookie:form.headers.getSetCookie()[0].split(";")[0]};
    }
    const headers=await begin();
    const send=(path,form,h=headers)=>fetch(base+path,{method:"POST",headers:h,body:new URLSearchParams(form),redirect:"manual"});
    const checkStatus=(h=headers)=>fetch(base+"/oauth/pair/status",{headers:h,redirect:"manual"});
    const wrong=await send("/oauth/owner",{key:worker.code});
    assert.equal(wrong.status,401);assert.match(await wrong.text(),/개인 Relay 키가 맞지/);
    assert.equal((await send("/oauth/pair",{digits:worker.code,ticket:"wrong"})).status,404);
    assert.equal((await send("/oauth/pair",{digits:worker.code,ticket:worker.ticket},{...headers,Origin:"https://unrelated.invalid"})).status,403);
    assert.equal((await send("/oauth/pair",{digits:worker.code,ticket:worker.ticket})).status,302);
    const waiting=await checkStatus();assert.equal(waiting.status,200);assert.equal(waiting.headers.get("location"),null);
    const proof=await result(req("/device/pairings/"+worker.pairingId,worker.secret));
    assert.ok((await waiting.text()).includes(proof.phrase));
    const stranger=await begin();
    assert.equal((await send("/oauth/pair",{digits:worker.code},stranger)).status,404);
    const peer=await result(req("/device/pairings/"+worker.pairingId+"/confirm",worker.secret,{}));
    const finished=await checkStatus();assert.equal(finished.status,302);
    const callback=new URL(finished.headers.get("location"));assert.equal(callback.searchParams.get("state"),"code-state");
    const tokenForm=new URLSearchParams({client_id:"pocket-worker-android",grant_type:"authorization_code",code:callback.searchParams.get("code"),redirect_uri:native,code_verifier:verifier});
    const grant=await result(fetch(base+"/oauth/token",{method:"POST",body:tokenForm}));
    const visible=await result(req("/v1/devices",grant.access_token));
    assert.deepEqual(visible.devices.map(d=>d.deviceId),[peer.deviceId]);
    assert.equal((await checkStatus()).status,400);
    const second=await result(req("/device/pairings",peer.access_token,{name:"Same phone"}),201);
    assert.equal((await send("/oauth/pair",{digits:second.code},stranger)).status,302);
    const same=await result(req("/device/pairings/"+second.pairingId+"/confirm",second.secret,{}));
    assert.equal(same.deviceId,peer.deviceId);
    assert.equal((await checkStatus(stranger)).status,302);
  });

  await t.test("Android code and QR pairing require device confirmation and the original controller proof", async () => {
    const nativeReq = (path, data) => fetch(base+path, {method:"POST", headers:{"Content-Type":"application/json","CF-Connecting-IP":"192.0.2.94"}, body: JSON.stringify(data)});
    const start = data => nativeReq("/controller/pairings/native/start",data);
    const finish = data => nativeReq("/controller/pairings/native/finish",data);
    for (const field of ["code","ticket"]) {
      const p = await result(nativeReq("/device/pairings",{name:"Native "+field}),201);
      const handle = random(), verifier = random(), proof = {handle,verifier};
      const payload = {handle,codeChallenge:sha(verifier),[field]:p[field],language:"ko"};
      const waiting = await result(start(payload),201);
      assert.match(waiting.phrase,/^[\w-]{8}$/); assert.equal(waiting.access_token,undefined);
      assert.equal((await result(start(payload),201)).phrase,waiting.phrase);
      assert.equal((await result(finish(proof),202)).access_token,undefined);
      assert.equal((await finish({handle,verifier:random()})).status,404);
      assert.equal((await req("/v1/devices",handle)).status,401);
      const onWorker = await result(req("/device/pairings/"+p.pairingId,p.secret));
      assert.equal(onWorker.phrase,waiting.phrase);
      const worker = await result(req("/device/pairings/"+p.pairingId+"/confirm",p.secret,{}));
      const paired = await result(finish(proof));
      assert.equal(paired.deviceId,worker.deviceId);
      assert.deepEqual((await result(req("/v1/devices",paired.access_token))).devices.map(d=>d.deviceId),[worker.deviceId]);
      assert.equal((await result(finish(proof))).refresh_token,paired.refresh_token);
      const refresh = new URLSearchParams({client_id:"pocket-worker-android",grant_type:"refresh_token",refresh_token:paired.refresh_token});
      await result(fetch(base+"/oauth/token",{method:"POST",body:refresh}));
      assert.equal((await finish(proof)).status,410);
    }
  });

  const webAdmin=(path,method="GET",body)=>fetch(base+path,{method,headers:{Cookie:adminJar,Origin:base,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
  const issue=async(duration="1h")=>result(webAdmin("/delegates","POST",{duration,deviceIds:[device]}),201);
  const submit=(access,id=randomUUID())=>req("/jobs",access,{deviceId:device,requestId:id,goal:"Open my notes and write a draft",language:"en"});

  await t.test("delegate creates and reads its own job, cannot approve or use other credential routes",async()=>{
    const d=await issue(), other=await issue("manual");
    assert.ok(d.token.startsWith("pwd1."));assert.equal(other.expiresAt,null);
    const requestId=randomUUID(), created=await result(submit(d.token,requestId),202);
    assert.equal((await result(submit(d.token,requestId),202)).commandId,created.commandId);
    assert.equal((await submit(other.token,requestId)).status,403);
    const path="/jobs/"+created.commandId;
    assert.equal((await result(req(path,d.token))).commandId,created.commandId);
    assert.equal((await req(path,other.token)).status,404);
    assert.equal((await req(path+"/cancel",other.token,{})).status,404);
    assert.deepEqual((await result(req("/status",other.token))).jobs,[]);
    for(const [url,method] of [["/v1/controller/mirror?device="+device,"GET"],[path+"/approve","POST"],["/v1/commands/"+created.commandId+"/approvals/"+randomUUID(),"POST"],
      ["/controller/pairings/claim","POST"],["/controller/pairings/native/start","POST"],["/controller/pairings/native/finish","POST"],["/device/pairings","POST"],["/v1/devices/"+device,"DELETE"],["/setup/gpt","POST"],["/delegates","POST"]]){
      const response=await fetch(base+url,{method,headers:{Authorization:"Bearer "+d.token,Cookie:adminJar,Origin:base}});
      assert.equal(response.status,403,url);
    }
    const job=await next();assert.equal(job.commandId,created.commandId);
    const gate={approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"c".repeat(64),summary:"Publish draft",button_label:"발행"};
    socket.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:1,state:"PENDING_APPROVAL",step:1,summary:"Review publishing",pending:gate}));
    await next();
    const state=await result(req(path,d.token));
    assert.equal(state.state,"PENDING_APPROVAL");assert.equal(state.pendingApproval.button_label,"발행");
    assert.ok(!("actionDigest" in state.pendingApproval));assert.ok(state.history.length);
    assert.equal((await req(path+"/approve",d.token,{})).status,403);
    assert.equal((await result(req(path+"/cancel",d.token,{}))).state,"CANCEL_REQUESTED");
    assert.equal((await next()).type,"CANCEL");
    socket.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:2,step:1,state:"CANCELLED",summary:"Stopped"}));await next();
    assert.equal((await webAdmin("/delegates/"+d.id,"DELETE")).status,200);
    assert.equal((await webAdmin("/delegates/"+other.id,"DELETE")).status,200);
  });
  await t.test("admin revocation is immediate, no delegate token in list, cross-origin issue denied",async()=>{
    const d=await issue("24h");
    const entries=await result(webAdmin("/delegates"));assert.ok(entries.tokens.some(t=>t.id===d.id));
    assert.ok(!JSON.stringify(entries).includes(d.token));
    assert.equal((await fetch(base+"/delegates",{method:"POST",headers:{Cookie:adminJar,Origin:"https://other.invalid"},body:"{}"})).status,403);
    assert.equal((await req("/delegates",token,{duration:"manual",deviceIds:[device]})).status,403);
    assert.equal((await req("/status",d.token)).status,200);
    await result(webAdmin("/delegates/"+d.id,"DELETE"));
    assert.equal((await req("/status",d.token)).status,401);
    assert.equal((await submit(d.token)).status,401);
    assert.equal((await req("/delegates",d.token)).status,401);
  });
  await t.test("delegate concurrency, scoped devices and sliding minute limit persist in SQLite",async()=>{
    const d=await issue();
    assert.equal((await req("/jobs",d.token,{deviceId:randomUUID(),requestId:randomUUID(),goal:"fixture"})).status,403);
    const submissions=await Promise.all([submit(d.token),submit(d.token)]);
    assert.deepEqual(submissions.map(x=>x.status).sort(),[202,429]);
    const job=await next();assert.equal(job.type,"COMMAND");
    const quota=await issue();
    for(let i=0;i<12;i++)assert.equal((await req("/status",quota.token)).status,200);
    const r=await req("/status",quota.token);assert.equal(r.status,429);assert.ok(r.headers.get("Retry-After"));
    await result(webAdmin("/delegates/"+d.id,"DELETE"));assert.equal((await next()).type,"CANCEL");
    socket.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:1,step:0,state:"CANCELLED",summary:"Revoked"}));await next();
    await result(webAdmin("/delegates/"+quota.id,"DELETE"));assert.equal((await req("/status",quota.token)).status,401);
  });
  await t.test("delegate UTC budgets, model-call replay and expired tokens",async()=>{
    const d=await issue(), today=Math.floor(Date.now()/86400000);
    const seed=(day,jobs,calls,requests,expired=false)=>result(req("/_test/delegate-budget",null,{id:d.id,day,jobs,calls,requests,expired}));
    await seed(today,10,0,0);
    assert.equal((await result(submit(d.token),429)).code,"DELEGATE_DAILY_JOBS");
    await seed(today,0,0,599);
    assert.equal((await req("/status",d.token)).status,200);
    assert.equal((await result(req("/status",d.token),429)).code,"DELEGATE_DAILY_REQUESTS");
    await seed(today-1,10,40,600);
    const task=await result(submit(d.token),202);
    assert.equal((await next()).commandId,task.commandId);
    await seed(today,1,39,1);
    const call=callId=>socket.send(JSON.stringify({type:"MODEL_CALL",commandId:task.commandId,callId}));
    const first=randomUUID();call(first);assert.equal((await next()).type,"MODEL_CALL_ACK");
    call(first);assert.equal((await next()).type,"MODEL_CALL_ACK");
    call(randomUUID());assert.equal((await next()).code,"DELEGATE_DAILY_GPT");
    await seed(today,1,40,0,true);
    assert.equal((await req("/status",d.token)).status,401);
    await result(webAdmin("/delegates/"+d.id,"DELETE"));
    assert.equal((await next()).type,"CANCEL");
    socket.send(JSON.stringify({type:"REPORT",commandId:task.commandId,seq:1,step:0,state:"CANCELLED",summary:"Expired"}));await next();
  });
  await t.test("direct grants bind one app, one worker and one single-use action to the current screen",async()=>{
    const grant=await result(webAdmin("/delegates","POST",{duration:"1h",deviceIds:[device],directApp:"Notebook Lab"}),201);
    const legacy=await issue();
    assert.equal(grant.directApp,"Notebook Lab");
    assert.equal((await result(submit(grant.token),409)).code,"UPDATE_WORKER_FOR_DIRECT_CONTROL");
    const supported=new WebSocket(base.replace("http:","ws:")+"/v1/worker/socket",{headers:{Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1"}});
    const frames=[], waiters=[];
    supported.on("message",buf=>{const e=JSON.parse(String(buf));if(waiters.length)waiters.shift()(e);else frames.push(e);});
    const take=()=>frames.length?Promise.resolve(frames.shift()):new Promise((ok,fail)=>{
      const timeout=setTimeout(()=>fail(Error("Direct frame timeout")),5000);
      waiters.push(v=>{clearTimeout(timeout);ok(v);});
    });
    await new Promise((ok,fail)=>{supported.once("open",ok);supported.once("error",fail);});
    t.after(()=>supported.terminate());
    const job=await result(submit(grant.token),202), path="/jobs/"+job.commandId;
    const directDevice=(await result(webAdmin("/status"))).devices.find(item=>item.deviceId===device);
    assert.equal(directDevice.supports_direct_control,true);
    assert.equal((await take()).directApp,"Notebook Lab");
    const report=(seq,step,state,extra={})=>supported.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq,step,state,summary:"Direct session",...extra}));
    const screen={turnId:randomUUID(),inApp:true,controls:[{id:"r.0",kind:"tap",label:"Close"}],text:["Offer"]};
    report(1,1,"RUNNING",{directTurn:screen});assert.equal((await take()).type,"ACK");
    assert.equal((await result(req(path,grant.token))).directTurn.controls[0].label,"Close");
    assert.equal((await result(req("/v1/commands/"+job.commandId,token))).directTurn,undefined);
    assert.equal((await req(path+"/actions",legacy.token,{turnId:screen.turnId,action:{type:"BACK"}})).status,403);
    supported.send(JSON.stringify({type:"MODEL_CALL",commandId:job.commandId,callId:randomUUID()}));
    assert.equal((await take()).code,"DIRECT_NO_MODEL");
    const act=(turnId,action)=>req(path+"/actions",grant.token,{turnId,action});
    assert.equal((await act(randomUUID(),{type:"CLICK",nodeId:"r.0"})).status,409);
    assert.equal((await act(screen.turnId,{type:"CLICK",nodeId:"r.99"})).status,409);
    assert.equal((await act(screen.turnId,{type:"CLICK",x:10,y:55})).status,400);
    const click={type:"CLICK",nodeId:"r.0"};
    await result(act(screen.turnId,click),202);
    assert.deepEqual((await take()).action,click);
    await result(act(screen.turnId,click),202);
    assert.equal((await act(screen.turnId,{type:"BACK"})).status,409);
    const pending={approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"d".repeat(64),button_label:"Delete",summary:"Confirm deletion"};
    report(2,1,"PENDING_APPROVAL",{pending});assert.equal((await take()).type,"ACK");
    const waiting=await result(req(path,grant.token));
    assert.equal(waiting.directTurn,undefined);assert.equal(waiting.pendingApproval.button_label,"Delete");
    assert.equal((await req(path+"/approve",grant.token,{})).status,403);
    assert.equal((await act(randomUUID(),{type:"BACK"})).status,409);
    await result(webAdmin("/delegates/"+grant.id,"DELETE"));assert.equal((await take()).type,"CANCEL");
    assert.equal((await act(screen.turnId,click)).status,401);
    report(3,1,"CANCELLED");assert.equal((await take()).type,"ACK");
    await result(webAdmin("/delegates/"+legacy.id,"DELETE"));

    const second=await result(webAdmin("/delegates","POST",{duration:"1h",deviceIds:[device],directApp:"Notes"}),201);
    const begin=async()=>{
      const {commandId}=await result(submit(second.token),202);await take();
      const turn={...screen,turnId:randomUUID(),text:["Temporary fixture text"]};
      supported.send(JSON.stringify({type:"REPORT",commandId,seq:1,step:1,state:"RUNNING",summary:"Waiting",directTurn:turn}));
      assert.equal((await take()).type,"ACK");
      return commandId;
    };
    const timed=await begin();
    await result(req("/_test/age-turn?id="+timed));
    assert.equal((await take()).type,"CANCEL");
    const expired=await result(req("/jobs/"+timed,second.token));
    assert.equal(expired.state,"EXPIRED");assert.equal(expired.directTurn,undefined);
    const lost=await begin();
    const disconnected=new Promise(ok=>supported.once("close",ok));supported.close();await disconnected;
    for(let i=0;i<30;i++){const r=await result(req("/_test/inspect?id="+lost));if(!r.active)break;await pause(80);}
    const closed=await result(req("/jobs/"+lost,second.token));
    assert.equal(closed.state,"FAILED");assert.equal(closed.directTurn,undefined);
    assert.ok(!(await result(req("/_test/inspect?id="+lost))).data.includes("Temporary fixture text"));
    await result(webAdmin("/delegates/"+second.id,"DELETE"));
  });

  await t.test("only an explicitly delegated reviewer can approve its own current action and answer its worker",async t=>{
    const options={duration:"1h",deviceIds:[device],reviewer:"delegate"};
    assert.equal((await webAdmin("/delegates","POST",options)).status,400);
    assert.equal((await webAdmin("/delegates","POST",{...options,directApp:"Notes",reviewer:"admin"})).status,400);
    const grant=()=>result(webAdmin("/delegates","POST",{...options,directApp:"Notebook Lab"}),201);
    const agent=await grant(), other=await grant(), restricted=await issue();
    const supported=new WebSocket(base.replace("http:","ws:")+"/v1/worker/socket",{headers:{Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1"}});
    const messages=on(supported,"message",{signal:AbortSignal.timeout(30000)});
    t.after(()=>{messages.return();supported.terminate();});
    await once(supported,"open");
    const take=async type=>{
      const {value:[buffer]}=await messages.next(), frame=JSON.parse(String(buffer));
      assert.equal(frame.type,type,JSON.stringify(frame));return frame;
    };
    const report=(job,seq,step,state,extra={})=>supported.send(JSON.stringify({type:"REPORT",commandId:job,seq,step,state,summary:"Fixture",...extra}));
    const start=async key=>{
      const {commandId:job}=await result(submit(key),202);await take("COMMAND");
      const path="/jobs/"+job, turnId=randomUUID();
      report(job,1,1,"RUNNING",{directTurn:{turnId,inApp:true,controls:[{id:"r.1",label:"블로그씨 질문",kind:"tap"}],text:[]}});await take("ACK");
      const proof={approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"f".repeat(64)};
      const pending={...proof,summary:"Notebook Lab · open a question",button_label:"블로그씨 질문"};
      report(job,2,1,"PENDING_APPROVAL",{pending});assert.equal((await take("ERROR")).code,"DIRECT_ACTION_REQUIRED");
      await result(req(path+"/actions",key,{turnId,action:{type:"CLICK",nodeId:"r.1"}}),202);await take("DIRECT_ACTION");
      report(job,2,1,"PENDING_APPROVAL",{pending});await take("ACK");
      return {job,path,proof,pending};
    };
    assert.equal(agent.reviewer,"delegate");assert.equal(restricted.reviewer,"owner");
    assert.equal((await req("/jobs",restricted.token,{deviceId:device,requestId:randomUUID(),goal:"Test",reviewer:"delegate"})).status,400);
    assert.equal((await req("/delegates",agent.token,{...options,directApp:"Notebook Lab"})).status,403);
    const {job,path,proof,pending}=await start(agent.token);
    const snapshot=await result(req("/status",agent.token));assert.equal(snapshot.reviewer,"delegate");
    assert.deepEqual(snapshot.jobs[0].pendingApproval,{...pending,expiresAt:snapshot.jobs[0].pendingApproval.expiresAt});
    assert.equal((await req(path+"/approve",other.token,proof)).status,404);
    assert.equal((await req(path+"/approve",restricted.token,proof)).status,403);
    assert.equal((await req("/v1/commands/"+job+"/approvals/"+proof.approvalId,agent.token,proof)).status,403);
    assert.equal((await req(path+"/approve",agent.token,{...proof,observationId:randomUUID()})).status,409);
    assert.equal((await req(path+"/approve",agent.token,{...proof,actionDigest:"a".repeat(64)})).status,409);
    await result(req(path+"/approve",agent.token,proof),202);
    assert.equal((await take("APPROVAL_DECISION")).actionDigest,proof.actionDigest);
    await result(req(path+"/approve",agent.token,proof),202);
    const questionId=randomUUID(), answer={questionId,answer:"Use the regular editor"};
    report(job,3,2,"PENDING_INPUT",{pending:{questionId,prompt:"Which editor?"}});await take("ACK");
    assert.equal((await result(req(path,agent.token))).pendingQuestion.prompt,"Which editor?");
    assert.equal((await req(path+"/answer",restricted.token,answer)).status,403);
    assert.equal((await req(path+"/answer",other.token,answer)).status,404);
    assert.equal((await req(path+"/answer",agent.token,{...answer,questionId:randomUUID()})).status,409);
    await result(req(path+"/answer",agent.token,answer),202);assert.equal((await take("INPUT_ANSWER")).answer,answer.answer);
    assert.equal((await req(path+"/answer",agent.token,{...answer,answer:"Different answer"})).status,409);
    report(job,4,3,"DONE",{result:"Finished without an owner response"});await take("ACK");
    const audit=JSON.parse((await result(req("/_test/inspect?id="+job))).data);
    assert.deepEqual(audit.decisions.map(d=>d.actor),["delegate","delegate"]);
    assert.equal(audit.state,"DONE");

    const expired=await start(other.token);
    await result(req("/_test/age-approval?id="+expired.job));await take("CANCEL");
    assert.equal((await req(expired.path+"/approve",other.token,expired.proof)).status,410);
    const revoked=await start(other.token);
    await result(webAdmin("/delegates/"+other.id,"DELETE"));await take("CANCEL");
    assert.equal((await req(revoked.path+"/approve",other.token,revoked.proof)).status,401);
    report(revoked.job,3,1,"CANCELLED");await take("ACK");
    for(const item of [agent,restricted])await result(webAdmin("/delegates/"+item.id,"DELETE"));
  });

  await t.test("a phone link crosses apps on a compatible worker while retaining owner review",async t=>{
    const scope={deviceIds:[device],controlScope:"phone"};
    const copy=(s=scope)=>webAdmin("/delegates/link","POST",s);
    assert.equal((await copy({...scope,directApp:"Notes"})).status,400);
    assert.equal((await copy({...scope,reviewer:"delegate"})).status,400);
    const grant=await result(copy(),201);
    assert.equal(grant.directApp,null);
    assert.equal(grant.reviewer,"owner");
    assert.equal((await result(copy({...scope,linkId:grant.id}))).id,grant.id);
    const oneApp=await result(webAdmin("/delegates/link","POST",{deviceIds:[device],directApp:"First app"}),201);
    assert.notEqual(oneApp.id,grant.id);
    const connectWorker=async phone=>{
      const w=new WebSocket(base.replace("http:","ws:")+"/v1/worker/socket",{headers:{
        Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1",...(phone?{"X-Pocket-Phone-Control":"1"}:{})}});
      await once(w,"open");t.after(()=>w.terminate());return w;
    };
    await connectWorker(false);
    assert.equal((await result(submit(grant.token),409)).code,"UPDATE_WORKER_FOR_PHONE_CONTROL");
    const worker=await connectWorker(true);
    const frames=on(worker,"message",{signal:AbortSignal.timeout(18000)});
    const take=async type=>{const {value}=await frames.next();const msg=JSON.parse(value[0]);assert.equal(msg.type,type);return msg;};
    assert.equal((await result(webAdmin("/status"))).devices.find(d=>d.deviceId===device).supports_phone_control,true);
    const ownerJob=await result(req("/v1/commands",token,{deviceId:device,requestId:randomUUID(),goal:"Use this screen"}),202);
    assert.equal((await take("COMMAND")).appSelection,"automatic");
    worker.send(JSON.stringify({type:"REPORT",commandId:ownerJob.commandId,seq:1,step:1,state:"DONE",summary:"Owner task",result:"Owner task"}));await take("ACK");
    assert.equal((await result(req("/status",grant.token))).controlScope,"phone");
    const {commandId}=await result(submit(grant.token),202);
    const command=await take("COMMAND");
    assert.equal(command.controlScope,"phone");assert.equal(command.appSelection,undefined);assert.equal(command.directApp,undefined);
    const path="/jobs/"+commandId;
    async function turn(step,view) {
      const snapshot={turnId:randomUUID(),controls:[],text:[],...view};
      worker.send(JSON.stringify({type:"REPORT",commandId,seq:step,step,state:"RUNNING",summary:"Direct controls",directTurn:snapshot}));
      await take("ACK");return snapshot.turnId;
    }
    const act=(turnId,action)=>req(path+"/actions",grant.token,{turnId,action});
    const launcher=await turn(1,{inApp:false,apps:["First app","Second app"]});
    assert.deepEqual((await result(req(path,grant.token))).directTurn.apps,["First app","Second app"]);
    assert.equal((await act(launcher,{type:"HOME"})).status,403);
    await result(act(launcher,{type:"OPEN_APP",name:"First app"}),202);
    assert.equal((await take("DIRECT_ACTION")).action.name,"First app");
    const first=await turn(2,{inApp:true,currentApp:"First app"});
    await result(act(first,{type:"OPEN_APP",name:"Second app"}),202);
    assert.equal((await take("DIRECT_ACTION")).action.name,"Second app");
    const second=await turn(3,{inApp:true,currentApp:"Second app"});
    assert.equal((await result(req(path,grant.token))).directTurn.currentApp,"Second app");
    assert.equal((await act(first,{type:"HOME"})).status,409);
    await result(act(second,{type:"HOME"}),202);
    assert.equal((await take("DIRECT_ACTION")).action.type,"HOME");
    assert.equal((await req(path+"/approve",grant.token,{})).status,403);
    await result(webAdmin("/delegates/"+grant.id,"DELETE"));await take("CANCEL");
    assert.equal((await req(path,grant.token)).status,401);
    worker.send(JSON.stringify({type:"REPORT",commandId,seq:4,step:3,state:"CANCELLED",summary:"Revoked"}));await take("ACK");
    const legacy=await result(submit(oneApp.token),202);
    assert.equal((await take("COMMAND")).controlScope,undefined);
    const legacyTurn=randomUUID();
    worker.send(JSON.stringify({type:"REPORT",commandId:legacy.commandId,seq:1,step:1,state:"RUNNING",summary:"One app",
      directTurn:{turnId:legacyTurn,inApp:true,controls:[],text:[]}}));await take("ACK");
    for(const action of [{type:"HOME"},{type:"OPEN_APP",name:"Second app"}])
      assert.equal((await req("/jobs/"+legacy.commandId+"/actions",oneApp.token,{turnId:legacyTurn,action})).status,403);
    await result(webAdmin("/delegates/"+oneApp.id,"DELETE"));await take("CANCEL");
    await frames.return();
  });

  await t.test("a connected phone operator receives the first controller goal and its own controls", async t=>{
    const scope={deviceIds:[device],controlScope:"phone"};
    const existing=await result(webAdmin("/delegates/link","POST",scope),201);
    assert.equal(existing.operator,false);
    assert.equal((await req("/delegates/link",existing.token,{...scope,operator:true})).status,403);
    const grant=await result(webAdmin("/delegates/link","POST",{...scope,operator:true,linkId:existing.id}));
    assert.equal(grant.token,existing.token);
    assert.equal(grant.operator,true);
    const limited=await result(webAdmin("/delegates","POST",{duration:"1h",deviceIds:[device]}),201);
    const openWorker=async(operator)=>{
      const w=new WebSocket(base.replace("http:","ws:")+"/v1/worker/socket",{headers:{
        Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1","X-Pocket-Phone-Control":"1",...(operator?{"X-Pocket-Operator":"1"}:{})}});
      await once(w,"open");t.after(()=>w.terminate());return w;
    };
    await openWorker(false);
    const draft={deviceId:device,requestId:randomUUID(),goal:"Open an editor and post the requested text",language:"en"};
    assert.equal((await result(req("/v1/commands",token,draft),409)).code,"UPDATE_WORKER_FOR_OPERATOR");
    const w=await openWorker(true), frames=on(w,"message",{signal:AbortSignal.timeout(19000)});
    const take=async(type)=>{const msg=JSON.parse((await frames.next()).value[0]);assert.equal(msg.type,type);return msg;};
    for (const [auth,endpoint,extra] of [[token,"/v1/commands",{executor:"worker"}],[limited.token,"/jobs",{}]]) {
      const receipt=await result(req(endpoint,auth,{...draft,requestId:randomUUID(),...extra}),202);
      const separate=await take("COMMAND");
      assert.equal(separate.operator,undefined);assert.equal(separate.controlScope,undefined);
      w.send(JSON.stringify({type:"REPORT",seq:1,step:1,commandId:receipt.commandId,state:"DONE",summary:"Done",result:"Done"}));await take("ACK");
    }
    const state=await result(webAdmin("/status"));
    const paired=state.devices.find(d=>d.deviceId===device);
    assert.deepEqual(paired.pickle_link,{id:grant.id,operator:true});assert.equal(paired.default_executor,"pickle");
    assert.equal((await result(req("/status",grant.token))).devices[0].pickle_link,undefined);
    const {commandId}=await result(req("/v1/commands",token,draft),202);
    const task=await take("COMMAND");
    assert.equal(task.commandId,commandId);assert.equal(task.operator,true);assert.equal(task.controlScope,"phone");assert.equal(task.appSelection,undefined);
    assert.equal((await result(req("/v1/commands",token,draft),202)).commandId,commandId);
    const path="/jobs/"+commandId;
    assert.equal((await result(req(path,grant.token))).goal,draft.goal);
    assert.equal((await req(path,limited.token)).status,404);
    assert.equal((await req("/jobs",limited.token,{...draft,requestId:randomUUID(),executor:"pickle"})).status,400);
    const report=(seq,state,extra={})=>w.send(JSON.stringify({type:"REPORT",seq,step:1,commandId,state,summary:state,...extra}));
    w.send(JSON.stringify({type:"MODEL_CALL",commandId,callId:randomUUID()}));
    assert.equal((await take("ERROR")).code,"DIRECT_NO_MODEL");
    const turnId=randomUUID();
    report(1,"RUNNING",{directTurn:{turnId,inApp:true,currentApp:"Notebook Lab",controls:[{kind:"tap",id:"r.1",label:"Write"}],text:[]}});await take("ACK");
    await result(req(path+"/actions",grant.token,{turnId,action:{type:"CLICK",nodeId:"r.1"}}),202);await take("DIRECT_ACTION");
    assert.equal(task.directSession,true);
    const question={questionId:randomUUID(),prompt:"Confirm account access",operatorMayAnswer:true};
    report(2,"PENDING_INPUT",{pending:question});
    assert.equal((await take("ACK")).state,"CANCELLED");await take("CANCEL");
    const stopped=await result(req(path,grant.token));
    assert.equal(stopped.state,"CANCELLED");assert.equal(stopped.pendingQuestion,undefined);
    const submitted=await result(req("/jobs",grant.token,{...draft,requestId:randomUUID()}),202);
    assert.equal((await take("COMMAND")).directSession,true);
    const proof={approvalId:randomUUID(),observationId:randomUUID(),actionDigest:"d".repeat(64)};
    w.send(JSON.stringify({type:"REPORT",commandId:submitted.commandId,seq:1,step:1,state:"PENDING_APPROVAL",
      summary:"Verification",pending:{...proof,summary:"Review transfer",button_label:"Transfer"}}));
    assert.equal((await take("ACK")).state,"CANCELLED");await take("CANCEL");
    assert.equal((await result(req("/jobs/"+submitted.commandId,grant.token))).pendingApproval,undefined);
    assert.equal((await req("/jobs/"+submitted.commandId+"/approve",grant.token,proof)).status,403);
    await result(webAdmin("/delegates/"+grant.id,"DELETE"));
    assert.equal((await req(path,existing.token)).status,401);
    assert.equal((await result(req("/v1/commands",token,draft),202)).commandId,commandId);
    assert.equal((await result(req("/v1/commands",token,{...draft,requestId:randomUUID(),executor:"pickle"}),409)).code,"PICKLE_NOT_CONNECTED");
    const own=await result(req("/v1/commands",token,{...draft,requestId:randomUUID(),executor:"worker"}),202);
    assert.equal((await take("COMMAND")).appSelection,"automatic");
    w.send(JSON.stringify({type:"REPORT",seq:1,step:1,commandId:own.commandId,state:"DONE",summary:"Done",result:"Done"}));await take("ACK");
    await result(webAdmin("/delegates/"+limited.id,"DELETE"));await frames.return();
  });

  await t.test("persistent phone control survives elapsed time and accepts only the current editor actions",async t=>{
    const endpoint="/v1/direct-sessions";
    const grant=await result(webAdmin("/delegates/link","POST",{deviceIds:[device],controlScope:"phone",operator:true}),201);
    const url=base.replace("http:","ws:")+"/v1/worker/socket";
    const oldHeaders={Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1","X-Pocket-Phone-Control":"1","X-Pocket-Operator":"1","X-Pocket-Resume":"1"};
    const legacy=new WebSocket(url,{headers:oldHeaders}), oldFrames=on(legacy,"message",{signal:AbortSignal.timeout(25000)});
    t.after(()=>legacy.terminate());await once(legacy,"open");
    const open={deviceId:device,requestId:randomUUID(),language:"en"};
    const job=await result(req(endpoint,grant.token,open),201), path=endpoint+"/"+job.commandId;
    assert.ok(Date.parse(JSON.parse((await oldFrames.next()).value[0]).deadline)>Date.now());
    const oldTurn={turnId:randomUUID(),currentApp:"Test browser",inApp:true,controls:[],text:[]};
    legacy.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:1,step:1,state:"RUNNING",summary:"Old screen",directTurn:oldTurn}));
    assert.equal(JSON.parse((await oldFrames.next()).value[0]).type,"ACK");
    const finite=await result(req(path,grant.token));assert.ok(Date.parse(finite.directTurn.expiresAt)>Date.now());
    await oldFrames.return();
    const w=new WebSocket(url,{headers:{...oldHeaders,"X-Pocket-Persistent":"1","X-Pocket-Editor":"1"}});
    const frames=on(w,"message",{signal:AbortSignal.timeout(25000)});
    t.after(()=>w.terminate());await once(w,"open");
    const take=async type=>{const m=JSON.parse((await frames.next()).value[0]);assert.equal(m.type,type,m.code);return m;};
    const cmd=await take("RESUME_DIRECT");
    assert.equal(cmd.commandId,job.commandId);assert.equal(cmd.reuseStep,true);
    assert.equal(cmd.deadline,null);assert.equal(cmd.persistentDirect,true);assert.equal(cmd.supportsEditorTools,true);
    let turn;
    for(let n=2;n<=65;n++){
      turn={turnId:randomUUID(),currentApp:"Test browser",inApp:true,controls:[],text:[],pointer:true,pointText:true,enterKey:true};
      w.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:n,step:n,state:"RUNNING",summary:"Screen",directTurn:turn}));
      assert.equal((await take("ACK")).seq,n);
    }
    const stored=await result(req("/_test/inspect?id="+job.commandId));
    assert.equal(stored.active,1);assert.equal(stored.due,0);
    assert.equal((await result(req("/_test/after-two-days?id="+job.commandId))).state,"RUNNING");
    const view=await result(req(path,grant.token));
    assert.equal(view.step,65);assert.equal(view.directTurn.expiresAt,null);assert.equal(view.directTurn.turnId,turn.turnId);
    assert.equal(view.persistentDirect,true);
    assert.equal((await result(req(endpoint,grant.token,{...open,requestId:randomUUID()}))).commandId,job.commandId);
    assert.equal((await req(path+"/actions",grant.token,{turnId:turn.turnId,action:{type:"TYPE_AT_POINT",text:"Draft"}})).status,400);
    assert.equal((await req(path+"/actions",grant.token,{turnId:turn.turnId,action:{type:"TYPE_AT_POINT",text:"Draft",previewId:randomUUID(),x:2500,y:4200}})).status,409);
    const preview=req(path+"/preview",grant.token,{turnId:turn.turnId});
    const frame=await take("PREVIEW_REQUEST");
    w.send(JSON.stringify({type:"POINTER_FRAME",commandId:job.commandId,turnId:turn.turnId,requestId:frame.requestId,jpeg:"/9j/2Q=="}));
    const picture=await result(preview);
    const edit={turnId:turn.turnId,action:{type:"TYPE_AT_POINT",text:"Draft",previewId:picture.previewId,x:4000,y:4200}};
    await result(req(path+"/actions",grant.token,edit),202);
    assert.deepEqual((await take("DIRECT_ACTION")).action,edit.action);
    await result(req(path+"/actions",grant.token,edit),202);
    turn={...turn,turnId:randomUUID()};
    w.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:66,step:66,state:"RUNNING",summary:"Text entered",directTurn:turn}));
    await take("ACK");
    await result(req(path+"/actions",grant.token,{turnId:turn.turnId,action:{type:"ENTER"}}),202);
    assert.equal((await take("DIRECT_ACTION")).action.type,"ENTER");
    await result(webAdmin("/delegates/"+grant.id,"DELETE"));
    assert.equal((await take("CANCEL")).commandId,job.commandId);
    assert.equal((await req(path,grant.token)).status,401);
    w.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:67,step:66,state:"CANCELLED",summary:"Stopped"}));
    await take("ACK");
    assert.ok((await result(req("/_test/inspect?id="+job.commandId))).due>Date.now());
    assert.equal((await result(req("/_test/after-two-days?id="+job.commandId))).state,null);
    await frames.return();
  });

  await t.test("a picture tap forwards the exact position once with no advertised controls",async t=>{
    const grant=await result(webAdmin("/delegates/link","POST",{deviceIds:[device],controlScope:"phone",operator:true}),201);
    const w=new WebSocket(base.replace("http:","ws:")+"/v1/worker/socket",{headers:{
      Authorization:"Bearer "+peer.access_token,"X-Pocket-Direct":"1","X-Pocket-Phone-Control":"1","X-Pocket-Operator":"1"}});
    const frames=on(w,"message",{signal:AbortSignal.timeout(20000)});
    t.after(()=>w.terminate());await once(w,"open");
    const take=async type=>{const value=JSON.parse((await frames.next()).value[0]);assert.equal(value.type,type);return value;};
    const job=await result(req("/v1/direct-sessions",grant.token,{deviceId:device,requestId:randomUUID(),language:"en"}),201);
    const path="/v1/direct-sessions/"+job.commandId;
    assert.equal((await take("COMMAND")).commandId,job.commandId);
    const turnId=randomUUID();
    w.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:1,step:1,state:"RUNNING",summary:"Feed",
      directTurn:{turnId,currentApp:"Feed",inApp:true,pointer:true,controls:[],text:[]}}));
    await take("ACK");
    const tap={turnId,action:{type:"POINTER_TAP",previewId:randomUUID(),x:8200,y:9310}};
    assert.equal((await req(path+"/actions",grant.token,tap)).status,409);
    const requested=req(path+"/preview",grant.token,{turnId});
    const frame=await take("PREVIEW_REQUEST");
    w.send(JSON.stringify({type:"POINTER_FRAME",commandId:job.commandId,turnId,requestId:frame.requestId,jpeg:"/9j/2Q=="}));
    tap.action.previewId=(await result(requested)).previewId;
    await result(req(path+"/actions",grant.token,tap),202);
    assert.deepEqual((await take("DIRECT_ACTION")).action,tap.action);
    await result(req(path+"/actions",grant.token,tap),202);
    await result(webAdmin("/delegates/"+grant.id,"DELETE"));
    assert.equal((await take("CANCEL")).commandId,job.commandId);
    w.send(JSON.stringify({type:"REPORT",commandId:job.commandId,seq:2,step:1,state:"CANCELLED",summary:"Stopped"}));
    await take("ACK");await frames.return();
  });

  await t.test("a private Pickle link survives repeat copies and time, and stops on disconnect or unpairing",async t=>{
    const pair=await result(req("/device/pairings",null,{name:"Link fixture"}),201);
    await result(req("/controller/pairings/claim",token,{ticket:pair.ticket}));
    const paired=await result(req("/device/pairings/"+pair.pairingId+"/confirm",pair.secret,{}));
    const scope={deviceIds:[paired.deviceId],directApp:"Notebook Lab",reviewer:"delegate"};
    const copy=(body=scope)=>webAdmin("/delegates/link","POST",body);
    assert.equal((await req("/delegates/link",null,scope)).status,401);
    assert.equal((await req("/delegates/link",token,scope)).status,403);
    assert.equal((await fetch(base+"/delegates/link",{method:"POST",headers:{Cookie:adminJar,Origin:"https://other.invalid","Content-Type":"application/json"},body:JSON.stringify(scope)})).status,403);
    assert.equal((await copy({...scope,deviceIds:[device,paired.deviceId]})).status,400);
    assert.equal((await copy({deviceIds:[device]})).status,400);
    assert.equal((await copy({...scope,duration:"1h"})).status,400);
    const legacy=await result(webAdmin("/delegates","POST",{...scope,duration:"manual"}),201);
    const replies=await Promise.all([copy(),copy({...scope,directApp:" Notebook Lab "})]);
    assert.deepEqual(replies.map(r=>r.status).sort(),[200,201]);
    const [first,second]=await Promise.all(replies.map(r=>r.json()));
    assert.ok(first.token===second.token,"the same scope produces the same private link");
    assert.equal(first.reusable,true);assert.equal(first.expiresAt,null);
    assert.equal(legacy.reusable,false);assert.notEqual(first.id,legacy.id);
    const list=await result(webAdmin("/delegates"));
    assert.equal(list.tokens.filter(item=>item.reusable).length,1);
    assert.ok(!JSON.stringify(list).includes(first.token));
    assert.equal((await req("/delegates/link",first.token,scope)).status,403);
    const recopy=await result(copy({...scope,linkId:first.id}));
    assert.ok(recopy.token===first.token);
    const day=Math.floor(Date.now()/DAY);
    const setUsage=date=>result(req("/_test/delegate-budget",null,{id:first.id,day:date,jobs:0,calls:0,requests:600}));
    await setUsage(day);
    const same=await result(copy());
    assert.equal((await result(req("/status",same.token),429)).code,"DELEGATE_DAILY_REQUESTS");
    await setUsage(day-1);
    const ownerReview=await result(copy({...scope,reviewer:"owner"}),201);
    const otherPhone=await result(copy({...scope,deviceIds:[device]}),201);
    const otherApp=await result(copy({...scope,directApp:"Notes"}),201);
    assert.equal(new Set([first.id,ownerReview.id,otherPhone.id,otherApp.id]).size,4);
    const temporary=await result(webAdmin("/delegates","POST",{...scope,duration:"1h"}),201);
    assert.notEqual(temporary.id,first.id);assert.ok(temporary.expiresAt);
    const simDate=Date.now()+400*DAY;
    const clock=t.mock.method(Date,"now",()=>simDate);
    try {
      const env={RELAY_SIGNING_KEY:signing}, proof=value=>verifyToken(env,"delegate",value.slice("pwd1.".length));
      assert.equal((await proof(first.token)).exp,null);
      await assert.rejects(proof(temporary.token),error=>error.status===401);
    } finally {clock.mock.restore();}
    assert.equal((await result(req("/status",first.token))).reviewer,"delegate");
    await result(webAdmin("/delegates/"+first.id,"DELETE"));
    assert.equal((await req("/status",first.token)).status,401);
    assert.equal((await copy({...scope,linkId:first.id})).status,410);
    const fresh=await result(copy(),201);assert.ok(fresh.token!==first.token);
    assert.equal((await copy({...scope,linkId:first.id})).status,410);
    await result(webAdmin("/v1/devices/"+paired.deviceId,"DELETE"));
    for(const grant of [fresh,otherApp,ownerReview])assert.equal((await req("/status",grant.token)).status,401);
    assert.equal((await req("/status",otherPhone.token)).status,200);
    assert.equal((await copy()).status,404);
    for(const grant of [otherPhone,temporary,legacy])await result(webAdmin("/delegates/"+grant.id,"DELETE"));
  });
});
