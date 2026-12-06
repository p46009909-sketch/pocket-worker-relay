import qrCode from "qrcode-generator";
import { DAY, check, digest, fields, json, open, parse, random, seal, string } from "./common.js";
import { WEB_CLIENT, accessCookie, readCookie, sameOrigin } from "./browser-session.js";
import { isDeviceOwner } from "./pair-login.js";
import { pairingLifetime } from "./pair-invitation.js";

export async function workerInvite(registry,request,url,raw,ip) {
  check(request.method==="POST",405,"METHOD");
  if (url.pathname==="/web/worker-invites") {
    sameOrigin(request);
    check(!request.headers.has("Authorization"),403,"ADMIN_WEB_ONLY");
    const owner=await open(registry.auth,"controller",readCookie(request,accessCookie));
    check(owner.client===WEB_CLIENT && !owner.onlyDevice && !isDeviceOwner(owner.owner),403,"ACCOUNT_ADMIN_REQUIRED");
    await registry.limit("worker-invite:"+owner.owner,4);
    const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0");
    const ticket=code+"."+random(), expires=Date.now()+300000;
    const payload="pocketworker://enroll?v=1&relay_url="+encodeURIComponent(url.origin)+"#ticket="+ticket;
    const qr=qrCode(0,"M"); qr.addData(payload,"Byte"); qr.make();
    const rows=Array.from({length:qr.getModuleCount()},(_,y)=>Array.from({length:qr.getModuleCount()},(_,x)=>qr.isDark(y,x)?"1":"0").join(""));
    await registry.put("i:"+await digest(ticket),{owner:owner.owner,expires},expires);
    return json({payload,rows,...pairingLifetime(expires)},201);
  }
  const data=parse(raw);
  fields(data,["ticket","verifier","name"]);
  check(typeof data.ticket==="string" && /^\d{6}\.[\w-]{43}$/.test(data.ticket) && typeof data.verifier==="string" && /^[\w-]{43}$/.test(data.verifier),400,"INVALID_INVITE");
  const name=string(data.name,80);
  const key="i:"+await digest(data.ticket), invitation=registry.get(key);
  check(invitation,410,"INVITE_EXPIRED");
  const proof=await digest(data.verifier);
  check(!invitation.proof || invitation.proof===proof,410,"INVITE_CONSUMED");
  await registry.limit("worker-register:"+ip,10);
  const room=registry.env.OWNERS.getByName(invitation.owner);
  if(!invitation.proof) {
    Object.assign(invitation,{proof,deviceId:crypto.randomUUID(),generation:crypto.randomUUID()});
    await registry.put(key,invitation,invitation.expires);
  }
  const peer={owner:invitation.owner,deviceId:invitation.deviceId,generation:invitation.generation};
  if(!invitation.enrolled) {
    const registered=await room.fetch("https://relay.internal/internal/enroll",{method:"POST",body:JSON.stringify({...peer,name})});
    check(registered.ok,503,"ENROLLMENT_FAILED");
    invitation.enrolled=true;
    await registry.put(key,invitation,invitation.expires);
  } else {
    const current=await room.fetch("https://relay.internal/internal/check-device",{method:"POST",body:JSON.stringify(peer)});
    check(current.ok,410,"INVITE_CONSUMED");
  }
  return json({...peer,access_token:await seal(registry.auth,"worker",peer,3600000),
    refresh_token:await seal(registry.auth,"device-refresh",peer,30*DAY),expires_in:3600});
}
