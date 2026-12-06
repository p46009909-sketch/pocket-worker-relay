const form = document.getElementById("device-pair");
if (form) {
  const digits = document.getElementById("digits");
  digits.addEventListener("input", () => {
    digits.value=digits.value.replace(/[^0-9]/g,"").slice(0,6);
  });
  let ticket;
  try { ticket = sessionStorage.getItem("pw-pair") || ""; } catch { ticket = ""; }
  if (form.dataset.retry==="code") {
    try { sessionStorage.removeItem("pw-pair"); } catch {}
    ticket="";
  }
  if (/^\d{6}(?:\.[\w-]{20,80})?$/.test(ticket)) {
    digits.value = ticket.slice(0,6);
    form.addEventListener("submit", () => {
      document.getElementById("ticket").value = ticket.length>6 && digits.value === ticket.slice(0,6) ? ticket : "";
    });
  }
}
const check = document.getElementById("check");
if (check) {
  let timer;
  const schedule = () => {
    clearTimeout(timer);
    if (!document.hidden) timer = setTimeout(() => location.replace(check.href), 10000);
  };
  document.addEventListener("visibilitychange", schedule);
  schedule();
}
