export function registrationPanel(api,t,update,report) {
  const el=id=>document.getElementById(id);
  const canvas=el("worker-qr"), button=el("new-invite"), label=el("invite-expiry");
  let expiry=0, count=0, shown=false, busy=false, timer, refreshTimer, generation=0;
  let serverClock;
  function clear() {
    generation++; expiry=0; shown=false; busy=false; button.disabled=false;
    clearTimeout(timer);clearTimeout(refreshTimer);canvas.hidden=true;canvas.width=0;label.textContent="";el("registration").hidden=true;
  }
  function watch() {
    clearTimeout(refreshTimer);
    if (document.hidden || !expiry || performance.now()>=expiry) return;
    refreshTimer=setTimeout(async()=>{try {await update();} catch {} finally {watch();}},12000);
  }
  function translate() {
    label.textContent=expiry ? t("qrUntil")+new Date(Date.now()+expiry-performance.now()).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"}) : "";
  }
  async function show() {
    if (busy) return;
    const current=generation; busy=true; button.disabled=true; shown=true;
    try {
      const invite=await api("/web/worker-invites",{});
      if (current!==generation) return;
      const size=invite.rows.length, scale=6;
      canvas.width=canvas.height=(size+8)*scale;
      const c=canvas.getContext("2d");c.fillStyle="white";c.fillRect(0,0,canvas.width,canvas.height);c.fillStyle="#102d2a";
      invite.rows.forEach((row,y)=>{for(let x=0;x<size;x++) if(row[x]==="1") c.fillRect((4+x)*scale,(4+y)*scale,scale,scale);});
      const now=performance.now();
      const serverNow=serverClock ? serverClock.time+now-serverClock.seen : Date.now();
      const ttl=invite.expiresInMs ?? Math.max(0,Date.parse(invite.expiresAt)-serverNow);
      canvas.hidden=false;expiry=now+ttl;report("");translate();clearTimeout(timer);
      timer=setTimeout(()=>{expiry=0;canvas.hidden=true;canvas.width=0;label.textContent=t("qrExpired");clearTimeout(refreshTimer);},Math.max(0,expiry-performance.now()));watch();
    } catch(e){if(current===generation)report(e.message);}
    finally {if(current===generation){busy=false;button.disabled=false;}}
  }
  button.onclick=show;
  document.addEventListener("visibilitychange",watch);
  return {clear,render(snapshot) {
    if (snapshot.server_time) serverClock={time:Date.parse(snapshot.server_time),seen:performance.now()};
    if (!snapshot.can_register_worker) { if(shown)clear(); return; }
    el("registration").hidden=false;
    if(expiry && snapshot.devices.length>count){clearTimeout(timer);clearTimeout(refreshTimer);expiry=0;canvas.hidden=true;canvas.width=0;label.textContent=t("redeemed");}
    if(expiry)translate();
    count=snapshot.devices.length;
    if(!shown && (!count || location.hash==="#register-worker")){
      if(location.hash==="#register-worker")history.replaceState(null,"",location.pathname);
      void show();
    }
  }};
}
