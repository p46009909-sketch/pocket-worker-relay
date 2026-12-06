import { check, fields, id, json } from "./common.js";
import { turnAvailable } from "./direct-control.js";

export function requestPreview(relay, job, data, now) {
  fields(data, ["turnId"]);
  const turn = job.directTurn, turnId = id(data.turnId);
  check(job.operator && job.controlScope === "phone" && job.state === "RUNNING" && turn?.pointer === true &&
    turn.turnId === turnId && turnAvailable(turn,now), 409, "REFRESH_DIRECT_SCREEN");
  const ws = relay.socket(job.deviceId);
  check(ws,409,"DIRECT_WORKER_UNAVAILABLE");
  check(!relay.previews.has(job.deviceId) && now - (job.pointerReceipt?.at || 0) >= 1500, 409, "PREVIEW_BUSY");
  const requestId = crypto.randomUUID();
  const previewWait = new Promise(resolve => {
    const finish = response => {
      clearTimeout(timer);
      relay.previews.delete(job.deviceId);
      resolve(response);
    };
    const timer = setTimeout(() => finish(json({code:"PREVIEW_UNAVAILABLE"}, 408)), 7500);
    relay.previews.set(job.deviceId, {requestId, turnId, jobId:job.id, ws, finish});
    try {
      job.pointerReceipt = {id:requestId, turnId, at:now};
      relay.write(job);
      ws.send(JSON.stringify({type:"PREVIEW_REQUEST", commandId:job.id, requestId, turnId}));
    } catch {
      finish(json({code:"PREVIEW_UNAVAILABLE"}, 409));
    }
  });
  return {previewWait};
}

export function receivePreview(relay, ws, device, packet, now) {
  const pending = relay.previews.get(device);
  if (!pending || ws !== pending.ws || packet.requestId !== pending.requestId || packet.commandId !== pending.jobId || packet.turnId !== pending.turnId) return;
  const job = relay.expire(relay.one("SELECT * FROM jobs WHERE id=?",pending.jobId), now);
  const grant = job?.delegateId && relay.one("SELECT expires FROM delegates WHERE id=?",job.delegateId);
  const live = job?.state === "RUNNING" && job.directTurn?.turnId === pending.turnId &&
    turnAvailable(job.directTurn,now) && (!job.delegateId || grant && (grant.expires === null || grant.expires > now));
  const image = packet.jpeg;
  if (!live || typeof image !== "string" || image.length > 160000 || !image.startsWith("/9j/") ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(image) || image.length % 4 !== 0) {
    pending.finish(json({code:"PREVIEW_UNAVAILABLE"},409));
    return;
  }
  pending.finish(json({previewId:pending.requestId, turnId:pending.turnId, jpeg:image}));
}
