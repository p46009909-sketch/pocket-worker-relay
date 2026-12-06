const $ = id => document.getElementById(id);

function connectionKit(grant) {
  const fragment=grant.reusable ? {link:grant.token} : {delegate_token:grant.token,connect:"1"};
  return location.origin+"/delegate#"+new URLSearchParams(fragment);
}

async function writeKit(text) {
  if (navigator.clipboard?.write && typeof ClipboardItem === "function") {
    const blob = text.then(value => new Blob([value], {type:"text/plain"}));
    const write = async () => navigator.clipboard.write([new ClipboardItem({"text/plain": blob})]);
    const [content, written] = await Promise.allSettled([blob, write()]);
    if (content.status === "rejected") throw content.reason;
    if (written.status === "rejected") throw written.reason;
  } else {
    await navigator.clipboard.writeText(await text);
  }
}

export function mountBridge({api, t, run, onPhoneLink}) {
  const form = $("issue-delegate"), app = $("bridge-app"), mode = $("bridge-mode"), ttl = $("ttl");
  const panel = $("bridge-panel"), start = $("issue-key");
  const grants = new Map();
  let available = [], selected = "", allowed = false, issued = [];
  let session = 0, selection = 0, listRevision = 0, busy = false;
  let feedback = "", errorText = "", manualGrant = "";
  const phone = () => mode.value === "phone";
  const singleApp = () => mode.value === "direct";
  const sharingLink = () => ttl.value==="manual";

  function clearFeedback() {
    selection++;
    feedback = ""; errorText = ""; manualGrant = "";
    $("manual-kit").value = "";
    $("kit-fallback").hidden = true;
  }
  function blocked() {
    const worker = available.find(d => d.deviceId === selected);
    if (!worker) return "empty";
    if (sharingLink() && worker.connection==="offline") return "";
    if (worker.connection === "offline") return "workerOffline";
    if (phone() && worker.supports_operator !== true) return "phoneUpdate";
    if (worker.supports_direct_control === false) return "directUpdate";
    return "";
  }
  function render() {
    $("bridge").hidden = !available.length && !allowed;
    $("bridge-access").hidden = allowed;
    $("bridge-login").href = "/web/login?lang=" + document.documentElement.lang;
    form.hidden = !allowed || !available.length;
    panel.hidden = !allowed;
    $("direct-grant").hidden = !singleApp();
    app.required = singleApp();
    app.placeholder = t("directExample");
    $("bridge-title").textContent = t(phone() ? "quickPhone" : "quickDirect");
    const sharing = sharingLink(), unavailable = blocked();
    const connection = available.find(d => d.deviceId === selected)?.pickle_link;
    const phoneHint = sharing && connection ? (connection.operator ? "phoneConnected" : "phoneLegacy") : "phoneHint";
    const hint = phone() ? phoneHint : "shareHint";
    $("bridge-hint").textContent = t(hint);
    $("bridge-options").querySelector("summary").textContent = t("kitOptions") + " · " + ttl.selectedOptions[0].textContent;
    start.textContent = t(sharing ? "copyPickleLink" : "quickCopy");
    start.setAttribute("aria-label", start.textContent + " · External AI Bridge");
    $("manual-kit").setAttribute("aria-label", t("copyManually") + " · External AI Bridge");
    $("bridge-update").hidden = !allowed || unavailable !== "phoneUpdate";
    start.disabled = busy || !allowed || Boolean(unavailable);
    for (const input of [app, mode, ttl]) input.disabled = busy;
    $("bridge-notice").textContent = allowed ? errorText || (feedback ? t(feedback) : unavailable ? t(unavailable) : "") : "";
  }
  function drawList() {
    const list = $("delegate-list");
    list.replaceChildren();
    if (!panel.open) return;
    if (!issued.length) list.textContent = t("noKits");
    for (const item of issued) {
      const line = document.createElement("p");
      const names = item.deviceIds.map(id => available.find(d => d.deviceId === id)?.displayName || id.slice(0,8));
      line.append(document.createTextNode(item.id.slice(0,8) + " · " +
        (item.controlScope==="phone" ? t("modePhone") : item.directApp ? item.directApp + " · " + t(item.reviewer==="delegate" ? "reviewerPickle" : "reviewerOwner") : t("modeCommands")) + " · " +
        names.join(", ") + " · " + (item.expiresAt ? new Date(item.expiresAt).toLocaleString() : t("untilRevoked")) + " "));
      if(item.reusable){
        const copy = document.createElement("button");
        copy.type="button";copy.className="bare";copy.textContent=t("copyLink");copy.disabled=busy;
        copy.onclick=()=>copyAccess({deviceIds:item.deviceIds,...(item.controlScope==="phone"?{controlScope:"phone",operator:true}:{directApp:item.directApp}),reviewer:item.reviewer,linkId:item.id},true);
        line.append(copy);
      }
      const remove = document.createElement("button");
      remove.type = "button"; remove.className = "bare"; remove.textContent = t(item.reusable?"disconnectLink":"revoke"); remove.disabled = busy;
      remove.onclick = () => run(async () => {
        if (busy) return;
        const owner = session;
        busy = true; render(); drawList();
        try {
          await api("/delegates/" + item.id, {}, true, "DELETE");
          if (owner !== session) return;
          clearFeedback();
          if (item.reusable && item.controlScope==="phone") onPhoneLink(item.deviceIds[0],null);
          for (const [key, grant] of grants) if (grant.id === item.id) grants.delete(key);
          await reload();
          if (owner === session) feedback = "revoked";
        } finally {
          if (owner === session) { busy = false; render(); drawList(); }
        }
      });
      line.append(remove); list.append(line);
    }
  }
  async function reload() {
    const revision = ++listRevision;
    const result = await api("/delegates");
    if (revision !== listRevision) return;
    issued = result.tokens;
    const ids = new Set(issued.map(item => item.id));
    for (const [key, grant] of grants) if (!ids.has(grant.id)) grants.delete(key);
    if (manualGrant && !ids.has(manualGrant)) clearFeedback();
    drawList();
  }
  async function issue(body, owner, shared) {
    const key = JSON.stringify(body);
    if (!shared && grants.has(key)) {
      await reload();
      const known = grants.get(key);
      if (known && (!known.expiresAt || Date.parse(known.expiresAt) > Date.now())) return known;
    }
    if (owner !== session) throw new DOMException("Session changed", "AbortError");
    const grant = await api(shared ? "/delegates/link" : "/delegates", body);
    if (owner !== session) throw new DOMException("Session changed", "AbortError");
    listRevision++;
    if(!shared)grants.set(key, grant);
    const details={...grant};
    delete details.token;
    issued = [details, ...issued.filter(item=>item.id!==grant.id)];
    if (grant.reusable && grant.controlScope==="phone") onPhoneLink(grant.deviceIds[0],{id:grant.id,operator:grant.operator===true});
    return grant;
  }
  function devices(items, id, canManage) {
    if (selected !== id || allowed !== Boolean(canManage)) clearFeedback();
    available = items; selected = id; allowed = Boolean(canManage);
    render(); drawList();
  }
  function clear() {
    session++; listRevision++;
    grants.clear(); available = []; issued = []; selected = ""; allowed = false; busy = false;
    form.reset(); panel.open = false; $("bridge-options").open = false;
    clearFeedback(); render(); drawList();
  }
  for (const el of [ttl, mode]) el.onchange = () => { clearFeedback(); render(); };
  app.oninput = () => { clearFeedback(); render(); };
  panel.ontoggle = () => { if (panel.open && allowed) run(reload); };
  form.onsubmit = event => {
    event.preventDefault();
    if (start.disabled || !allowed || blocked()) return;
    const appName = app.value.trim();
    if (singleApp() && !appName) { app.value = ""; app.reportValidity(); return; }
    const shared=sharingLink();
    const body = {deviceIds:[selected]};
    if(!shared)body.duration=ttl.value;
    if (phone()) { body.controlScope = "phone"; body.operator = true; }
    if (singleApp()) { body.directApp = appName; body.reviewer = "owner"; }
    return copyAccess(body,shared);
  };
  async function copyAccess(body,shared) {
    if (busy || !allowed) return;
    clearFeedback();
    const owner = session, context = selection;
    const current = () => session === owner && selection === context && allowed;
    busy = true; feedback = shared ? "preparingLink" : "issuingKit"; render(); drawList();
    let grantId;
    const text = issue(body, owner, shared).then(grant => {
      if (!current()) throw new DOMException("Selection changed", "AbortError");
      grantId = grant.id;
      return connectionKit(grant);
    });
    const [kit, copied] = await Promise.allSettled([text, writeKit(text)]);
    if (owner !== session) return;
    busy = false; feedback = "";
    if (current()) {
      if (kit.status === "rejected") errorText = kit.reason.message;
      else if (copied.status === "fulfilled") feedback = shared ? "linkCopied" : "kitCopied";
      else {
        manualGrant = grantId;
        $("manual-kit").value = kit.value; $("kit-fallback").hidden = false;
        $("manual-kit").focus(); $("manual-kit").select();
      }
    }
    render(); drawList();
  }
  return {devices, clear};
}
