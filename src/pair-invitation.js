import { check, digest, json, random } from "./common.js";

export function pairingLifetime(expires) {
  return { expiresAt: new Date(expires).toISOString(), expiresInMs: Math.max(0, expires - Date.now()) };
}

function credentials(code, pairingId, secret, ticket, expires) {
  return json({ code, pairingId, secret, ticket, ...pairingLifetime(expires) }, 201);
}

async function replacementKeys(pairingId, workerSecret) {
  const code = pairingId.split(".")[0];
  const secret = await digest("worker|" + pairingId + "|" + workerSecret);
  const ticket = code + "." + await digest("ticket|" + pairingId + "|" + workerSecret);
  return { secret, ticket };
}

async function issue(registry, device, previous) {
  let code;
  do {
    code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");
  } while (code === previous?.code || registry.get("p:" + code) || registry.get("pr:" + code));
  const pairingId = code + "." + random();
  const { secret, ticket } = previous ? await replacementKeys(pairingId, previous.secret)
    : { secret: random(), ticket: code + "." + random() };
  const expires = Date.now() + 300_000;
  const p = { ...device, pairingId, proof: await digest(secret), ticket: await digest(ticket), expires };
  await registry.scheduleExpiry(expires);
  registry.ctx.storage.transactionSync(() => {
    registry.writeTemp("p:" + code, p, expires);
    if (previous) {
      registry.drop("p:" + previous.code);
      registry.writeTemp("pr:" + previous.code, { previousId: previous.id, pairingId, proof: previous.proof }, expires);
    }
  });
  return credentials(code, pairingId, secret, ticket, expires);
}

export function startInvitation(registry, name, peer) {
  return issue(registry, { name, deviceId: peer?.deviceId || crypto.randomUUID(),
    generation: peer?.generation || crypto.randomUUID(), bound: !!peer, boundOwner: peer?.owner });
}

export async function refreshInvitation(registry, id, workerSecret, ip) {
  const code = id.split(".")[0], proof = await digest(workerSecret);
  const previous = registry.get("p:" + code);
  if (previous?.pairingId === id) {
    check(previous.proof === proof, 404, "PAIRING_UNAVAILABLE");
    check(!previous.confirmed, 409, "PAIRING_CONFIRMED");
    await registry.limit("start:" + ip, 5);
    const { name, deviceId, generation, bound, boundOwner } = previous;
    return issue(registry, { name, deviceId, generation, bound, boundOwner }, { code, id, secret: workerSecret, proof });
  }
  const receipt = registry.get("pr:" + code);
  check(receipt?.previousId === id && receipt.proof === proof, 404, "PAIRING_UNAVAILABLE");
  const nextCode = receipt.pairingId.split(".")[0], next = registry.get("p:" + nextCode);
  check(next?.pairingId === receipt.pairingId && !next.confirmed, 410, "PAIRING_REPLACED");
  const { secret, ticket } = await replacementKeys(next.pairingId, workerSecret);
  return credentials(nextCode, next.pairingId, secret, ticket, next.expires);
}
