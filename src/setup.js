import { SCOPES, b64, check, digest, json, random, unb64 } from "./common.js";
import { issueWebSession, sameOrigin } from "./browser-session.js";
import { newKeyBox } from "./bootstrap-key.js";

export const legacySetup = env => env.RELAY_SIGNING_KEY?.length >= 32 && env.OWNER_SETUP_KEY?.length >= 24;
export const setupRecord = registry => {
  const row = registry.sql.exec("SELECT v FROM settings WHERE k='admin_v1'").toArray()[0];
  return row ? JSON.parse(row.v) : null;
};

async function passwordHash(env,password,salt) {
  const encoder = new TextEncoder();
  const pepper=await crypto.subtle.importKey("raw",encoder.encode(env.SETUP_CODE),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const input=await crypto.subtle.sign("HMAC",pepper,encoder.encode("admin-password/v1|"+password));
  const key=await crypto.subtle.importKey("raw",input,"PBKDF2",false,["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",iterations:100000,salt:unb64(salt)},key,256));
}

export async function validPassword(registry,value) {
  if (typeof value!=="string" || value.length>512) return false;
  if (legacySetup(registry.env)) return await digest(value)===await digest(registry.env.OWNER_SETUP_KEY);
  const entry=setupRecord(registry);
  return !!entry && await passwordHash(registry.env,value,entry.salt)===entry.hash;
}

export async function setup(registry,request,url,raw,ip) {
  const ko=(url.searchParams.get("lang") || request.headers.get("Accept-Language") || "en").toLowerCase().startsWith("ko");
  const t=(en,kr)=>ko?kr:en;
  const page=(error="",status=200)=>registry.page("<h2>"+t("Set up your relay","내 Relay 시작하기")+"</h2><p>"+
    t("Enter the setup code you chose in Cloudflare, then choose your administrator password.","Cloudflare 배포 화면에서 입력한 설정 코드를 확인하고, 앞으로 사용할 관리자 비밀번호를 정하세요.")+"</p>"+
    (error?"<p role=alert>"+error+"</p>":"")+"<form method=post><label>"+t("Cloudflare setup code","Cloudflare 설정 코드")+
    "<input name=proof type=password autocomplete=off required maxlength=512></label><label>"+t("New administrator password · at least 12 characters","새 관리자 비밀번호 · 12자 이상")+
    "<input name=password type=password minlength=12 maxlength=128 autocomplete=new-password required></label><button>"+t("Save and register a phone","저장하고 공기계 등록")+"</button></form><a href='?lang="+
    (ko?"en":"ko")+"'>"+(ko?"English":"한국어")+"</a>",{ko},status);
  check(!legacySetup(registry.env) && !setupRecord(registry),403,"SETUP_LOCKED");
  if (!registry.env.SETUP_CODE || registry.env.SETUP_CODE.length<20) return registry.page("<h2>"+t("Finish the Cloudflare setup","Cloudflare 설정을 마쳐 주세요")+"</h2><p>"+
    t("In your Worker, open Settings → Variables and Secrets. Add SETUP_CODE as a Secret of at least 20 characters, deploy, then reload.","Cloudflare의 해당 Worker → Settings → Variables and Secrets에서 SETUP_CODE를 Secret으로 추가하고 20자 이상 입력하세요. Deploy 후 이 화면을 새로고침하세요.")+"</p>",{ko},503);
  if(request.method==="GET") return page();
  check(request.method==="POST",405,"METHOD");
  sameOrigin(request);
  await registry.limit("bootstrap:"+ip,5);
  const form=new URLSearchParams(raw), password=form.get("password") || "";
  if(await digest(form.get("proof")||"")!==await digest(registry.env.SETUP_CODE)) return page(t("The setup code did not match your Cloudflare entry.","Cloudflare에 입력한 설정 코드와 일치하지 않습니다."),403);
  if(password.length<12 || password.length>128 || password===form.get("proof")) return page(t("Use a different password of 12 to 128 characters.","설정 코드와 다른 12~128자 비밀번호를 입력하세요."),400);
  const salt=random(), hash=await passwordHash(registry.env,password,salt), box=await newKeyBox(registry.env);
  registry.sql.exec("INSERT INTO settings(k,v) VALUES('admin_v1',?)",JSON.stringify({salt,hash,box}));
  const grant={owner:"self-host-owner",label:t("Relay administrator","Relay 관리자"),scopes:SCOPES};
  registry.sql.exec("INSERT OR IGNORE INTO owners(id) VALUES(?)",grant.owner);
  const headers=new Headers({Location:"/#register-worker","Cache-Control":"no-store","Referrer-Policy":"no-referrer"});
  await issueWebSession(registry,grant,headers);
  return new Response(null,{status:303,headers});
}
