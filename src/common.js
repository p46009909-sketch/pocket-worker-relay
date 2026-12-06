import { signingKey } from "./bootstrap-key.js";
export const DAY = 86_400_000;
export const JOB_LIFETIME = 15 * 60_000;
export const TERMINAL = new Set(["DONE", "FAILED", "CANCELLED", "EXPIRED", "OUTCOME_UNKNOWN"]);
export const SCOPES = ["devices.read", "commands.read", "commands.write", "approvals.write"];
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class Fault extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

export function check(condition, status, code) {
  if (!condition) throw new Fault(status, code);
}

export function json(value, status = 200, extra = {}) {
  return Response.json(value, { status, headers: { "Cache-Control": "no-store", ...extra } });
}

export function failure(error) {
  if (!(error instanceof Fault)) throw error;
  return json({ code: error.code, message: error.message }, error.status,
    error.status === 429 ? { "Retry-After": "60" } : {});
}

export function fields(body, allowed) {
  check(body && typeof body === "object" && !Array.isArray(body) &&
    Object.keys(body).every(k => allowed.includes(k)), 400, "INVALID_FIELDS");
}

export function string(value, max, min = 1) {
  check(typeof value === "string" && value.trim().length >= min && value.length <= max, 400, "INVALID_TEXT");
  return value;
}

export function id(value) {
  check(typeof value === "string" && UUID.test(value), 400, "INVALID_ID");
  return value.toLowerCase();
}

export async function bodyText(request, limit = 24_576) {
  check(Number(request.headers.get("content-length") || 0) <= limit, 413, "BODY_TOO_LARGE");
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw new Fault(413, "BODY_TOO_LARGE");
    }
    chunks.push(value);
  }
  return new Blob(chunks).text();
}

export function parse(text) {
  try { return JSON.parse(text); } catch { throw new Fault(400, "INVALID_JSON"); }
}

export function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function unb64(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
}

export const random = () => b64(crypto.getRandomValues(new Uint8Array(32)));
export const digest = async text => b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

export async function seal(env, purpose, claims, lifetimeMs) {
  const exp = purpose === "delegate" && lifetimeMs === null ? null : Date.now() + lifetimeMs;
  const data = b64(new TextEncoder().encode(JSON.stringify({ ...claims, purpose, exp })));
  return data + "." + b64(await crypto.subtle.sign("HMAC", await signingKey(env), new TextEncoder().encode(data)));
}

export async function open(env, purpose, token) {
  const key = await signingKey(env);
  try {
    const [data, signature, extra] = token.split(".");
    if (!data || !signature || extra !== undefined || token.length > 8192) throw Error();
    if (!await crypto.subtle.verify("HMAC", key, unb64(signature), new TextEncoder().encode(data))) throw Error();
    const claims = JSON.parse(new TextDecoder().decode(unb64(data)));
    if (claims.purpose !== purpose || (!(purpose === "delegate" && claims.exp === null) &&
        (!Number.isSafeInteger(claims.exp) || claims.exp <= Date.now()))) throw Error();
    return claims;
  } catch { throw new Fault(401, "INVALID_OR_EXPIRED_TOKEN"); }
}

export function bearer(request) {
  const auth = request.headers.get("Authorization") || "";
  check(auth.startsWith("Bearer "), 401, "BEARER_REQUIRED");
  return auth.slice(7);
}
