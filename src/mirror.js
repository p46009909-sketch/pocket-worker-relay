import { check, fields, id, parse } from "./common.js";

const stun = [{urls:["stun:stun.cloudflare.com:3478"]}];
const tag = (device, side) => "mirror:" + device + ":" + side;
const other = side => side === "worker" ? "viewer" : "worker";

async function iceServers(env, expires) {
  if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN || !/^[a-f0-9]{32}$/i.test(env.TURN_KEY_ID)) return stun;
  try {
    const ttl = Math.max(1, Math.min(3600, Math.ceil((expires - Date.now()) / 1000)));
    const response = await fetch("https://rtc.live.cloudflare.com/v1/turn/keys/" + env.TURN_KEY_ID + "/credentials/generate-ice-servers", {
      method:"POST", headers:{Authorization:"Bearer " + env.TURN_KEY_API_TOKEN,"Content-Type":"application/json"},
      body:JSON.stringify({ttl}), signal:AbortSignal.timeout(4500)
    });
    if (!response.ok) return stun;
    const result = await response.json();
    const entries = [].concat(result.iceServers || []).filter(s => s && typeof s.username === "string" && typeof s.credential === "string")
      .map(s => ({urls:[].concat(s.urls).filter(u=>/^turns?:turn\.cloudflare\.com:\d+(?:\?transport=(?:tcp|udp))?$/.test(u)),username:s.username,credential:s.credential}))
      .filter(s => s.urls.length);
    return stun.concat(entries);
  } catch { return stun; }
}

function live(relay, device, side) {
  return relay.ctx.getWebSockets(tag(device,side)).find(ws => ws.readyState === 1 && ws.deserializeAttachment()?.exp > Date.now());
}

export function endMirror(relay, ws) {
  const self = ws.deserializeAttachment();
  if (!self?.mirror || !self.session) return;
  for (const peer of relay.ctx.getWebSockets(tag(self.device,other(self.mirror)))) {
    if (peer.deserializeAttachment()?.session === self.session && peer.readyState === 1) peer.close(1000,"sharing ended");
  }
}

export function revokeMirror(relay, device) {
  for (const side of ["worker","viewer"]) {
    for (const ws of relay.ctx.getWebSockets(tag(device,side))) if (ws.readyState === 1) ws.close(1008,"device revoked");
  }
}

export async function attachMirror(relay, req, side) {
  const worker = side === "worker";
  const device = id(worker ? req.headers.get("X-Device") : new URL(req.url).searchParams.get("device"));
  const scoped = req.headers.get("X-Scope-Device");
  check(!scoped || scoped === device,403,"DEVICE_SCOPE");
  const record = relay.one("SELECT generation FROM devices WHERE id=?",device);
  check(record && (!worker || record.generation === req.headers.get("X-Generation")),403,"DEVICE_REVOKED");
  const exp = Number(req.headers.get("X-Expires"));
  check(exp > Date.now(),401,"SESSION_EXPIRED");
  check(!live(relay,device,side),409,"MIRROR_BUSY");
  const peer = live(relay,device,other(side));
  const [client,ws] = Object.values(new WebSocketPair());
  const self = {mirror:side,device,exp};
  relay.ctx.acceptWebSocket(ws,[tag(device,side)]);
  ws.serializeAttachment(self);
  if (peer) {
    const previous = peer.deserializeAttachment();
    const session = crypto.randomUUID(), expires = Math.min(exp,previous.exp);
    const servers = await iceServers(relay.env,expires);
    if (ws.readyState === 1 && peer.readyState === 1 && !previous.session && expires > Date.now()) {
      for (const [socket,state] of [[ws,self],[peer,previous]]) {
        socket.serializeAttachment({...state,session,phase:"offer"});
        socket.send(JSON.stringify({type:"ready",expires,iceServers:servers}));
      }
    } else { ws.close(1000,"sharing ended"); if(peer.readyState===1)peer.close(1000,"sharing ended"); }
  } else ws.send(JSON.stringify({type:"waiting",expires:exp}));
  return new Response(null,{status:101,webSocket:client});
}

export function signalMirror(relay, ws, frame) {
  const self = ws.deserializeAttachment();
  const peer = live(relay,self.device,other(self.mirror));
  check(self.exp > Date.now() && self.session && peer?.deserializeAttachment()?.session === self.session,403,"MIRROR_ENDED");
  check(typeof frame === "string" && frame.length <= 49152,413,"MIRROR_FRAME_SIZE");
  const message = parse(frame);
  fields(message,["type","sdp"]);
  const offer = self.mirror === "worker";
  const type = offer ? "offer" : "answer";
  check(message.type === type && self.phase === type,409,"MIRROR_SEQUENCE");
  const sdp = message.sdp;
  check(typeof sdp === "string" && sdp.startsWith("v=0") && (sdp.match(/^m=/gm)||[]).length === 1 &&
    /^m=video [1-9]\d* /m.test(sdp) && /^a=fingerprint:sha-256 /im.test(sdp) &&
    (offer ? /^a=sendonly\r?$/m : /^a=recvonly\r?$/m).test(sdp),400,"MIRROR_VIDEO_REQUIRED");
  const phase = offer ? "answer" : "connected";
  ws.serializeAttachment({...self,phase});
  peer.serializeAttachment({...peer.deserializeAttachment(),phase});
  peer.send(JSON.stringify({type,sdp}));
}
