export const ACTIVE_INTERVAL = 2500;
export function nextActivePoll(jobs, visibility, now, lastSeen) {
  if (visibility !== "visible") return null;
  let next = null;
  for (const job of jobs) {
    if (job.state !== "RUNNING" && job.state !== "PENDING_APPROVAL") continue;
    const due = Math.max(0,(lastSeen.get(job.commandId) ?? now) + ACTIVE_INTERVAL - now);
    if (!next || due < next.delay) next = { id: job.commandId, delay: due };
  }
  return next;
}
