export function liveScreen(t) {
  const button=document.getElementById("mirror-toggle");
  const status=document.getElementById("mirror-status");
  const video=document.getElementById("mirror-video");
  let device="", session=null, message="mirrorViewHint";
  function render() {
    button.disabled=!device;
    button.textContent=t(session ? "mirrorStop" : "mirrorWatch");
    status.textContent=t(message);
  }
  function finish(current, reason) {
    if (current!==session || !current) return;
    session=null;
    for (const timer of current.timers) clearTimeout(timer);
    current.pc?.close();
    if (current.ws.readyState<2) current.ws.close(1000,"watching ended");
    video.pause();video.srcObject=null;video.hidden=true;
    message=reason;render();
  }
  function timeout(current, delay, reason) {
    const timer=setTimeout(()=>finish(current,reason),Math.max(1,delay));
    current.timers.push(timer);
    return timer;
  }
  function state(value) {message=value;render();}
  async function handle(current, msg) {
    if (session!==current) return;
    if (msg.type==="waiting") {
      timeout(current,msg.expires-Date.now(),"mirrorEnded");
      state("mirrorWait");return;
    }
    if (msg.type==="ready") {
      if (current.pc) throw Error();
      clearTimeout(current.wait);
      timeout(current,msg.expires-Date.now(),"mirrorEnded");
      current.connect=timeout(current,28000,"mirrorNetwork");
      const pc=new RTCPeerConnection({iceServers:msg.iceServers});
      current.pc=pc;
      pc.ondatachannel=()=>finish(current,"mirrorNetwork");
      pc.ontrack=event=>{
        if(session!==current || event.track.kind!=="video") return;
        video.srcObject=new MediaStream([event.track]);
        video.hidden=false;
        video.play().catch(()=>{ if(current===session) video.controls=true; });
        event.track.onended=()=>finish(current,"mirrorEnded");
      };
      pc.onconnectionstatechange=()=>{
        if(current!==session) return;
        if(pc.connectionState==="connected") {clearTimeout(current.connect);state("mirrorLive");}
        if(["closed","disconnected","failed"].includes(pc.connectionState)) finish(current,"mirrorNetwork");
      };
      state("mirrorConnecting");return;
    }
    if (msg.type!=="offer" || !current.pc || current.pc.remoteDescription) throw Error();
    const pc=current.pc;
    await pc.setRemoteDescription({type:"offer",sdp:msg.sdp});
    await pc.setLocalDescription(await pc.createAnswer());
    if(pc.iceGatheringState!=="complete") await new Promise(resolve=>{
      const complete=()=>{if(pc.iceGatheringState==="complete") done();};
      const done=()=>{clearTimeout(timer);pc.removeEventListener("icegatheringstatechange",complete);resolve();};
      const timer=setTimeout(done,6500);
      pc.addEventListener("icegatheringstatechange",complete);complete();
    });
    if(session!==current) return;
    if(!pc.localDescription?.sdp.includes("a=candidate:")) throw Error();
    current.ws.send(JSON.stringify({type:"answer",sdp:pc.localDescription.sdp}));
  }
  button.addEventListener("click",()=>{
    if(session) {finish(session,"mirrorEnded");return;}
    if(!device || !window.RTCPeerConnection) {state("mirrorNetwork");return;}
    const url=new URL("/v1/controller/mirror",location.origin);
    url.protocol=location.protocol==="https:" ? "wss:" : "ws:";
    url.searchParams.set("device",device);
    const ws=new WebSocket(url);
    const current={ws,pc:null,timers:[]};
    session=current;state("mirrorConnecting");
    current.wait=timeout(current,120000,"mirrorWaitEnd");
    let sequence=Promise.resolve();
    ws.onmessage=e=>{sequence=sequence.then(()=>handle(current,JSON.parse(e.data))).catch(()=>finish(current,"mirrorNetwork"));};
    ws.onerror=()=>finish(current,"mirrorNetwork");
    ws.onclose=event=>finish(current,event.wasClean ? "mirrorEnded" : "mirrorNetwork");
  });
  document.addEventListener("visibilitychange",()=>{if(document.hidden)finish(session,"mirrorEnded");});
  window.addEventListener("pagehide",()=>finish(session,"mirrorEnded"));
  return {
    select(id) {
      if(device!==id) {finish(session,"mirrorEnded");device=id;message="mirrorViewHint";}
      render();
    },
    stop() { finish(session,"mirrorEnded");device="";render(); }
  };
}
