import test from "node:test";
import assert from "node:assert/strict";
import { nextActivePoll } from "../web/poll-policy.js";

test("only visible running and approval jobs get 2.5-second fallback reads", () => {
  const job = state => [{commandId:"a",state}];
  const seen = new Map([["a",1000]]);
  for (const state of ["RUNNING","PENDING_APPROVAL"]) {
    assert.equal(nextActivePoll(job(state),"visible",1000,seen).delay,2500);
    assert.equal(nextActivePoll(job(state),"visible",3500,seen).delay,0);
    assert.equal(nextActivePoll(job(state),"hidden",3500,seen),null);
  }
  for (const state of ["IDLE","QUEUED","PENDING_INPUT","DONE","CANCELLED","EXPIRED"]) {
    assert.equal(nextActivePoll(job(state),"visible",3500,seen),null);
  }
});
