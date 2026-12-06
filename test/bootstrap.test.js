import decodeQR from "jsqr";
import test from "node:test";
import assert from "node:assert/strict";
import { createHash,randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { spawn,execFileSync } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { join,resolve } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";

async function port() {
  const s=createServer();await new Promise(ok=>s.listen(0,"127.0.0.1",ok));
  const value=s.address().port;await new Promise(ok=>s.close(ok));return value;
}
const secret=()=>randomBytes(32).toString("base64url");
const sha=s=>createHash("sha256").update(s).digest("base64url");

test("first deploy, permanent admin lock, private QR registration and two-phone scope", {timeout:120000},async t=>{
  const p=await port(), inspector=await port(), base="http://127.0.0.1:"+p, proof=secret(), password=secret();
  const state=await mkdtemp(join(tmpdir(),"pocket-first-run-"));
  let cli;
  async function boot(){
    cli=spawn(process.execPath,[resolve("node_modules/wrangler/bin/wrangler.js"),"dev","--local","--ip","127.0.0.1","--port",String(p),"--inspector-port",String(inspector),"--persist-to",state,"--var","SETUP_CODE:"+proof],
      {windowsHide:true,stdio:"ignore",env:{...process.env,WRANGLER_SEND_METRICS:"false",CI:"true"}});
    for(let i=0;i<120;i++){try{if((await fetch(base+"/health")).ok)return;}catch{}await sleep(200);}
    throw Error("Relay did not start");
  }
  async function stop(){if(cli && cli.exitCode===null){const ended=new Promise(ok=>cli.once("exit",ok));if(process.platform==="win32")execFileSync("taskkill",["/pid",String(cli.pid),"/t","/f"],{stdio:"ignore",windowsHide:true});else cli.kill("SIGTERM");await ended;}}
  t.after(stop);await boot();
  let jar, first, second, native, flow, flowVerifier;
  const get=(path,headers={})=>fetch(base+path,{headers,redirect:"manual"});
  const post=(path,data,headers={})=>fetch(base+path,{method:"POST",headers:{Origin:base,"Content-Type":"application/json",...headers},body:JSON.stringify(data),redirect:"manual"});
  const setup=(code,origin=base)=>fetch(base+"/setup",{method:"POST",headers:{Origin:origin},body:new URLSearchParams({proof:code,password}),redirect:"manual"});
  const auth=token=>({Authorization:"Bearer "+token});
  await t.test("anonymous or wrong-origin setup cannot claim the relay; one simultaneous submit succeeds",async()=>{
    assert.equal((await get("/")).headers.get("location"),"/setup");
    assert.match(await (await get("/setup?lang=ko")).text(),/관리자 비밀번호/);
    assert.equal((await setup(secret())).status,403);assert.equal((await setup(proof,"https://unexpected.invalid")).status,403);
    assert.equal((await post("/device/pairings",{name:"early"})).status,503);
    const race=await Promise.all([setup(proof),setup(proof)]);
    assert.deepEqual(race.map(r=>r.status).sort(),[303,403]);
    jar=race.find(r=>r.status===303).headers.getSetCookie().map(c=>c.split(";")[0]).join("; ");
    assert.ok(jar.includes("__Host-pw_access="));assert.equal((await get("/setup")).status,403);
  });
  await t.test("database lock and admin login survive a fresh worker process",async()=>{
    await stop();await boot();
    assert.equal((await get("/setup")).status,403);assert.equal((await setup(proof)).status,403);
    assert.equal((await (await get("/health")).json()).setup,"ready");
    assert.equal((await get("/internal/key-box")).ok,false);
    const web=await get("/web/login"), authPage=await fetch(new URL(web.headers.get("location"),base));
    const response=await fetch(base+"/oauth/owner",{method:"POST",headers:{Origin:base,Cookie:authPage.headers.getSetCookie()[0].split(";")[0]},body:new URLSearchParams({key:password}),redirect:"manual"});
    assert.equal(response.status,302);
    assert.equal((await (await get("/status",{Cookie:jar})).json()).can_register_worker,true);
  });
  await t.test("QR is single-use, origin-checked and retryable by its original worker",async()=>{
    assert.equal((await post("/web/worker-invites",{})).status,401);
    assert.equal((await post("/web/worker-invites",{},{Cookie:jar,Origin:"https://unexpected.invalid"})).status,403);
    for(const name of ["original","other"]){
      const qr=await post("/web/worker-invites",{},{Cookie:jar});assert.equal(qr.status,201);
      const invitation=await qr.json(), link=new URL(invitation.payload), ticket=new URLSearchParams(link.hash.slice(1)).get("ticket");
      assert.ok(invitation.expiresInMs>295000 && invitation.expiresInMs<=300000);
      assert.equal(link.searchParams.get("relay_url"),base);assert.ok(invitation.rows.every(row=>/^[01]+$/.test(row)&&row.length===invitation.rows.length));
      const width=(invitation.rows.length+8)*4, pixels=new Uint8ClampedArray(width*width*4).fill(255);
      invitation.rows.forEach((row,y)=>[...row].forEach((bit,x)=>{
        if(bit==="0")return;
        for(let dy=0;dy<4;dy++)for(let dx=0;dx<4;dx++){
          const at=(((y+4)*4+dy)*width+(x+4)*4+dx)*4;
          pixels[at]=pixels[at+1]=pixels[at+2]=0;
        }
      }));
      assert.equal(decodeQR(pixels,width,width)?.data,invitation.payload);
      const body={ticket,name,verifier:secret()}, registered=await post("/device/register",body);assert.equal(registered.status,200);
      const peer=await registered.json();if(name==="original")first=peer;else second=peer;
      assert.equal((await (await post("/device/register",body)).json()).deviceId,peer.deviceId);
      assert.equal((await post("/device/register",{...body,verifier:secret()})).status,410);
    }
    assert.equal((await (await get("/status",{Cookie:jar})).json()).devices.length,2);
  });
  await t.test("the Android controller sees only the confirmed QR-enrolled phone and keeps the web admin paired",async()=>{
    const invitation=await (await post("/device/pairings",{name:"original"},auth(first.access_token))).json();
    flow=secret();flowVerifier=secret();
    const waiting=await post("/controller/pairings/native/start",{code:invitation.code,handle:flow,codeChallenge:sha(flowVerifier)});
    assert.equal(waiting.status,201);
    const claim={handle:flow,verifier:flowVerifier};
    assert.equal((await post("/controller/pairings/native/finish",claim)).status,202);
    assert.equal((await post("/device/pairings/"+invitation.pairingId+"/confirm",{},auth(invitation.secret))).status,200);
    native=(await (await post("/controller/pairings/native/finish",claim)).json()).access_token;
    assert.deepEqual((await (await get("/v1/devices",auth(native))).json()).devices.map(d=>d.deviceId),[first.deviceId]);
    assert.equal((await (await get("/status",auth(native))).json()).devices.length,1);
    assert.equal((await post("/v1/commands",{deviceId:second.deviceId},auth(native))).status,403);
    assert.equal((await fetch(base+"/v1/devices/"+second.deviceId,{method:"DELETE",headers:auth(native)})).status,403);
    assert.equal((await (await get("/v1/devices",{Cookie:jar})).json()).devices.length,2);
  });
  await t.test("refresh replaces a pending claim and QR, survives a lost response, and reconnects the same device",async()=>{
    const issued=await post("/device/pairings",{name:"original"},auth(first.access_token));
    assert.equal(issued.status,201);
    const old=await issued.json(), oldPath="/device/pairings/"+old.pairingId;
    const oldClaim={handle:secret(),verifier:secret()};
    const start=(field,value,claim)=>post("/controller/pairings/native/start",{
      [field]:value,handle:claim.handle,codeChallenge:sha(claim.verifier)
    });
    assert.equal((await start("ticket",old.ticket,oldClaim)).status,201);
    assert.equal((await post(oldPath+"/refresh",{},auth(secret()))).status,404);
    const responses=await Promise.all([1,2].map(()=>post(oldPath+"/refresh",{},auth(old.secret))));
    assert.deepEqual(responses.map(r=>r.status),[201,201]);
    const [fresh,replay]=await Promise.all(responses.map(r=>r.json()));
    for(const field of ["pairingId","ticket","code","secret","expiresAt"]) assert.ok(fresh[field]===replay[field],field);
    assert.match(fresh.code,/^\d{6}$/);
    assert.ok(fresh.code!==old.code && fresh.ticket.startsWith(fresh.code+".") && fresh.secret!==old.secret);
    assert.ok(fresh.expiresInMs>295000 && fresh.expiresInMs<=300000);
    assert.equal((await get(oldPath,auth(old.secret))).status,404);
    assert.equal((await post(oldPath+"/confirm",{},auth(old.secret))).status,404);
    assert.equal((await post("/controller/pairings/native/finish",oldClaim)).status,410);
    for(const field of ["code","ticket"]) assert.equal((await start(field,old[field],{handle:secret(),verifier:secret()})).status,404);
    const path="/device/pairings/"+fresh.pairingId, claim={handle:secret(),verifier:secret()};
    const waiting=await (await get(path,auth(fresh.secret))).json();
    assert.equal(waiting.state,"WAITING");assert.equal(waiting.phrase,undefined);
    const nativeStart=await start("code",fresh.code,claim);assert.equal(nativeStart.status,201);
    const phrase=(await nativeStart.json()).phrase;
    assert.equal((await start("ticket",fresh.ticket,claim)).status,201);
    assert.equal((await post("/controller/pairings/native/finish",claim)).status,202);
    assert.ok((await (await get(path,auth(fresh.secret))).json()).phrase===phrase);
    const confirmed=await post(path+"/confirm",{},auth(fresh.secret));assert.equal(confirmed.status,200);
    assert.equal((await confirmed.json()).deviceId,first.deviceId);
    const connected=await post("/controller/pairings/native/finish",claim);assert.equal(connected.status,200);
    assert.equal((await connected.json()).deviceId,first.deviceId);
    assert.equal((await post(path+"/refresh",{},auth(fresh.secret))).status,409);
    assert.equal((await post(oldPath+"/refresh",{},auth(old.secret))).status,410);
    assert.equal((await get("/status",{...auth(first.access_token),"X-Pocket-Role":"worker"})).status,200);
  });
  await t.test("a rate-limited refresh keeps the displayed invitation usable",async()=>{
    const issued=await post("/device/pairings",{name:"Refresh limit"},auth(first.access_token));
    assert.equal(issued.status,201);
    let current=await issued.json();
    for(let attempt=0;attempt<6;attempt++) {
      const endpoint="/device/pairings/"+current.pairingId;
      const next=await post(endpoint+"/refresh",{},auth(current.secret));
      if(next.status===429) {
        assert.ok(Number(next.headers.get("Retry-After"))>0);
        assert.equal((await (await get(endpoint,auth(current.secret))).json()).state,"WAITING");
        return;
      }
      assert.equal(next.status,201);
      current=await next.json();
    }
    assert.fail("The issuance budget must also cover refresh");
  });
});
