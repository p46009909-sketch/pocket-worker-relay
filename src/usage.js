const names = ["daily_requests", "daily_sqlite_writes", "daily_gpt_calls", "websocket_messages", "alarm_invocations"];
export const utcDay = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);
export const nextReset = day => new Date(Date.parse(day + "T00:00:00Z") + 86400000).toISOString();
export const emptyUsage = day => Object.fromEntries([["day", day], ...names.map(k => [k, 0])]);
export function addUsage(total, part) {
  if (total.day === part.day) for (const name of names) total[name] += part[name];
  return total;
}

export class Usage {
  constructor(storage) {
    this.storage = storage;
    storage.sql.exec("CREATE TABLE IF NOT EXISTS usage(slot INTEGER PRIMARY KEY CHECK(slot=1),day TEXT NOT NULL,daily_requests INTEGER,daily_sqlite_writes INTEGER,daily_gpt_calls INTEGER,websocket_messages INTEGER,alarm_invocations INTEGER)");
    if (!storage.sql.exec("PRAGMA table_info(usage)").toArray().some(column => column.name === "reset_at_utc")) {
      storage.sql.exec("ALTER TABLE usage ADD COLUMN reset_at_utc TEXT");
    }
    this.sql = { exec: (...args) => {
      const result = storage.sql.exec(...args);
      if (this.delta) this.delta.daily_sqlite_writes += result.rowsWritten;
      return result;
    } };
  }
  async setAlarm(at) {
    await this.storage.setAlarm(at);
    if (this.delta) this.delta.daily_sqlite_writes++;
  }
  snapshot(now = Date.now()) {
    const day = utcDay(now);
    const row = this.storage.sql.exec("SELECT day,daily_requests,daily_sqlite_writes,daily_gpt_calls,websocket_messages,alarm_invocations FROM usage WHERE slot=1 AND day=?", day).toArray()[0];
    return row || emptyUsage(day);
  }
  async event(kind, operation, now = Date.now()) {
    const d = emptyUsage(utcDay(now));
    if (kind) d[kind] = 1;
    this.delta = d;
    try { return await operation(); }
    finally {
      this.delta = null;
      d.daily_sqlite_writes++;
      const day = d.day;
      const base = this.snapshot(now);
      addUsage(base, d);
      this.storage.sql.exec("INSERT INTO usage(slot,day,daily_requests,daily_sqlite_writes,daily_gpt_calls,websocket_messages,alarm_invocations,reset_at_utc) VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(slot) DO UPDATE SET day=excluded.day,daily_requests=excluded.daily_requests,daily_sqlite_writes=excluded.daily_sqlite_writes,daily_gpt_calls=excluded.daily_gpt_calls,websocket_messages=excluded.websocket_messages,alarm_invocations=excluded.alarm_invocations,reset_at_utc=excluded.reset_at_utc",
        day, ...names.map(k => base[k]), nextReset(day));
    }
  }
}
