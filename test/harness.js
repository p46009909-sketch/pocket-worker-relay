import worker, { OwnerRelay } from "../src/worker.js";
import { json, DAY, seal, SCOPES } from "../src/common.js";
export { Registry } from "../src/registry.js";

export class TestRelay extends OwnerRelay {
  async fetch(req) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/_test/")) return super.fetch(req);
    const command = url.searchParams.get("id");
    if (url.pathname === "/_test/delegate-budget") {
      const {id,day,jobs,calls,requests,expired}=await req.json();
      this.sql.exec("UPDATE delegates SET day=?,jobs=?,calls=?,request_day=?,requests=? WHERE id=?",day,jobs,calls,day,requests,id);
      if(expired)this.sql.exec("UPDATE delegates SET expires=? WHERE id=?",Date.now()-10,id);
      return json({});
    }
    if (url.pathname === "/_test/age-approval" || url.pathname === "/_test/age-turn") {
      const job = JSON.parse(this.one("SELECT data FROM jobs WHERE id=?",command).data);
      const at=Date.now()+650;
      const interaction=url.pathname.endsWith("age-turn") ? job.directTurn : job.pending;
      interaction.expiresAt=new Date(at).toISOString();
      this.write(job);await this.ctx.storage.setAlarm(at);
      return json({at});
    }
    if (url.pathname === "/_test/after-two-days") {
      const row=this.one("SELECT * FROM jobs WHERE id=?",command);
      return json({state:this.expire(row,Date.now()+2*DAY)?.state ?? null});
    }
    if (url.pathname === "/_test/inspect") return json(this.one("SELECT active,due,data FROM jobs WHERE id=?", command) || {});
    if (url.pathname === "/_test/age") {
      const job = JSON.parse(this.one("SELECT data FROM jobs WHERE id=?", command).data);
      const at = Date.now() + 1300;
      if (job.state === "DONE" || job.state === "EXPIRED") job.updated = at - DAY;
      else job.deadline = at;
      this.write(job);
      await this.ctx.storage.setAlarm(at);
      return json({ at });
    }
    if (url.pathname === "/_test/midnight") {
      const before = Date.parse("2026-12-05T08:59:59.999+09:00"), after = before + 1;
      await this.meter.event("daily_requests", () => { this.meter.delta.daily_gpt_calls++; }, before);
      const yesterday = this.meter.snapshot(before), reset = this.meter.snapshot(after);
      await this.meter.event("daily_requests", () => {}, after);
      return json({ yesterday, reset, today: this.meter.snapshot(after) });
    }
    return new Response(null, {status:404});
  }
}

export default { async fetch(req, env, ctx) {
  const url = new URL(req.url);
  if (url.pathname === "/_test/ready") return json({ ready: true });
  if (url.pathname === "/_test/other-owner") return json({token:await seal(env,"controller",{owner:"test-other",scopes:SCOPES},60_000)});
  if (url.pathname.startsWith("/_test/")) {
    const name = url.pathname === "/_test/midnight" ? "test-clock" : "self-host-owner";
    return env.OWNERS.getByName(name).fetch(req);
  }
  return worker.fetch(req, env, ctx);
} };
