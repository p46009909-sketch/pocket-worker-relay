import { b64, unb64, check } from "./common.js";

const encoder = new TextEncoder();
const aad = encoder.encode("pocket-worker/signing-key/v1");
const loaded = new WeakMap();

async function wrappingKey(env) {
  check(typeof env.SETUP_CODE === "string" && env.SETUP_CODE.length >= 20,503,"SETUP_CODE_REQUIRED");
  const bytes = await crypto.subtle.digest("SHA-256",encoder.encode("pocket-worker/wrap/v1|" + env.SETUP_CODE));
  return crypto.subtle.importKey("raw",bytes,"AES-GCM",false,["encrypt","decrypt"]);
}

export async function newKeyBox(env) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const cipher = await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:aad},await wrappingKey(env),secret);
  return {iv:b64(iv),cipher:b64(cipher)};
}

async function importSigningKey(env) {
  let material;
  if (env.RELAY_SIGNING_KEY?.length >= 32) material=encoder.encode(env.RELAY_SIGNING_KEY);
  else {
    let box;
    if (env.getKeyBox) box=env.getKeyBox();
    else {
      const response=await env.REGISTRY.getByName("registration").fetch("https://relay.internal/internal/key-box");
      check(response.ok,503,"SETUP_REQUIRED");
      box=await response.json();
    }
    check(box,503,"SETUP_REQUIRED");
    material=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(box.iv),additionalData:aad},await wrappingKey(env),unb64(box.cipher));
  }
  return crypto.subtle.importKey("raw",material,{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
}

export async function signingKey(env) {
  if (!loaded.has(env)) loaded.set(env,importSigningKey(env).catch(e=>{loaded.delete(env);throw e;}));
  return loaded.get(env);
}
