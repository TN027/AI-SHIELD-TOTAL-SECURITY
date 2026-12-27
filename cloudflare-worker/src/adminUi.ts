// Branded AI Shield Total Security HTML UI (Public Landing + Private Admin Login + Admin Dashboard SPA)

const SHARED_CSS = `
:root{--bg:#061426;--side:#071B33;--card:#0C2543;--border:#23496C;--green:#48E329;--blue:#0788F5;--text:#F3F7FC;--muted:#A7BDD3;--warn:#FFB547;--red:#FF505A;--input:#081C34}
*{box-sizing:border-box;font-family:"Segoe UI",system-ui,-apple-system,sans-serif}
body{margin:0;background:radial-gradient(circle at top right,#0D2D52 0%,var(--bg) 52%);color:var(--text);min-height:100vh}
a{color:#58B4FF;text-decoration:none}a:hover{text-decoration:underline}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;box-shadow:0 12px 30px rgba(0,0,0,.35)}
.btn{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:600;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.btn:hover{filter:brightness(1.12)}
.btn-green{background:#1F9E1A}.btn-red{background:#C63641}.btn-sec{background:#102E52;border:1px solid var(--border);color:var(--text)}.btn-sm{padding:5px 9px;font-size:11.5px;border-radius:6px}
input,select,textarea{background:var(--input);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:9px 11px;font-size:13px;width:100%;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--blue)}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
.muted{color:var(--muted);font-size:12.5px}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600;text-transform:uppercase}
.b-active{background:#143B1B;color:var(--green);border:1px solid #297B23}
.b-pending{background:#3A2C12;color:var(--warn);border:1px solid #806020}
.b-suspended,.b-expired{background:#3A2212;color:#FFA259;border:1px solid #8A4A1F}
.b-revoked,.b-rejected{background:#3D181C;color:var(--red);border:1px solid #872D35}
.shield{width:46px;height:52px;flex:none}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid rgba(35,73,108,.6);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-bottom:16px}
.kpi-val{font-size:24px;font-weight:700;margin-bottom:2px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.tricolor{display:inline-flex;width:20px;height:13px;border-radius:2px;overflow:hidden;border:1px solid rgba(255,255,255,.25);vertical-align:middle;flex-direction:column}
.tricolor i:nth-child(1){flex:1;background:#FF9933}.tricolor i:nth-child(2){flex:1;background:#fff}.tricolor i:nth-child(3){flex:1;background:#138808}
.hidden{display:none!important}
.toast{position:fixed;bottom:18px;right:18px;background:#0F3259;border:1px solid var(--green);color:var(--text);padding:10px 16px;border-radius:9px;box-shadow:0 10px 25px rgba(0,0,0,.45);z-index:99}
`;

const SHIELD_SVG = `<svg class="shield" viewBox="0 0 64 72" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="sg" x1="0" y1="0" x2="64" y2="72"><stop offset="0%" stop-color="#48E329"/><stop offset="100%" stop-color="#0A8F1E"/></linearGradient><linearGradient id="sb" x1="0" y1="0" x2="64" y2="72"><stop offset="0%" stop-color="#B8D4EE"/><stop offset="50%" stop-color="#0788F5"/><stop offset="100%" stop-color="#0B3B6B"/></linearGradient></defs><path d="M32 3L6 13v20c0 17.5 11.2 31.8 26 36 14.8-4.2 26-18.5 26-36V13L32 3z" fill="url(#sb)"/><path d="M32 8L11 16v17c0 14.7 9.1 26.8 21 30.6C43.9 59.8 53 47.7 53 33V16L32 8z" fill="url(#sg)"/><path d="M21 35l7.5 7.5L44 26" stroke="#fff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

export function renderLandingPage(supportWa: string, waDigits: string, repoUrl: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AI Shield Total Security — License &amp; Support</title><style>${SHARED_CSS}
.wrap{max-width:760px;margin:0 auto;padding:44px 18px}
</style></head><body><div class="wrap">
<div class="card" style="padding:30px">
<div class="row" style="margin-bottom:16px">${SHIELD_SVG}<div><h1 style="margin:0;font-size:24px">AI Shield Total Security</h1><div style="color:var(--green);font-weight:600;font-size:13.5px">Smarter Protection. A Safer You.</div></div></div>
<p class="muted" style="line-height:1.6">Official license activation &amp; verification service for <b>AI Shield Total Security</b> Windows desktop software. All malware scanning, real-time monitoring, ad blocking, local AI classification, PC cleaning, and water reminders run locally on your PC.</p>
<div class="row" style="margin:18px 0">
<a class="btn btn-green" href="https://wa.me/${waDigits}?text=Hello%2C%20I%20need%20support%20or%20a%20license%20for%20AI%20Shield%20Total%20Security." target="_blank" rel="noopener">WhatsApp Support (${supportWa})</a>
<a class="btn btn-sec" href="${repoUrl}/releases" target="_blank" rel="noopener">Download Releases</a>
<a class="btn" href="/admin">Admin Sign In</a>
</div>
<hr style="border:0;border-top:1px solid var(--border);margin:20px 0"/>
<div class="muted">Developed by <b>Ravi Patidar</b> &bull; <span class="tricolor"><i></i><i></i><i></i></span> Made in India &bull; Made For India &bull; Support: <b>${supportWa}</b></div>
</div></div></body></html>`;
}

export function renderLoginPage(supportWa: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Admin Login — AI Shield Total Security</title><style>${SHARED_CSS}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.box{width:100%;max-width:410px}
.err{background:#3D181C;border:1px solid #872D35;color:#FFD0D4;padding:9px 12px;border-radius:8px;font-size:12.5px;margin-bottom:12px}
</style></head><body>
<div class="box card" style="padding:28px">
<div class="row" style="margin-bottom:18px">${SHIELD_SVG}<div><div style="font-size:18px;font-weight:700">AI Shield Admin</div><div class="muted">Private License Portal</div></div></div>
<div id="err" class="err hidden"></div>
<form id="f" autocomplete="off">
<div style="margin-bottom:12px"><label for="u">Administrator Username</label><input id="u" name="username" required placeholder="Ravi Patel" autocomplete="username"/></div>
<div style="margin-bottom:12px"><label for="p">Password</label><input id="p" name="password" type="password" required placeholder="Enter password" autocomplete="current-password"/></div>
<div id="totpWrap" class="hidden" style="margin-bottom:12px"><label for="t">Authenticator 2FA Code (6 digits)</label><input id="t" name="totpCode" inputmode="numeric" maxlength="6" placeholder="123456"/></div>
<button id="submitBtn" class="btn btn-green" style="width:100%;justify-content:center;padding:11px">Sign In</button>
</form>
<div class="muted" style="margin-top:16px;font-size:11.5px;text-align:center">No public registration. Protected by rate limiting, lockout &amp; audit logging.<br/>Developed by <b>Ravi Patidar</b> &bull; Made in India &bull; ${supportWa}</div>
</div>
<script>
const f=document.getElementById('f'),u=document.getElementById('u'),p=document.getElementById('p'),t=document.getElementById('t'),err=document.getElementById('err'),btn=document.getElementById('submitBtn'),tw=document.getElementById('totpWrap');
f.addEventListener('submit',async e=>{
  e.preventDefault();err.classList.add('hidden');btn.disabled=true;btn.textContent='Signing in...';
  try{
    const r=await fetch('/admin/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u.value.trim(),password:p.value,totpCode:t.value.trim()})});
    const d=await r.json();
    if(r.ok&&d.ok){location.replace('/admin');return;}
    if(d.totpRequired){tw.classList.remove('hidden');}
    err.textContent=d.message||'Sign in failed.';err.classList.remove('hidden');
  }catch{err.textContent='Network error. Please retry.';err.classList.remove('hidden');}
  finally{btn.disabled=false;btn.textContent='Sign In';}
});
</script></body></html>`;
}

export function renderAdminDashboard(username: string, csrfToken: string, supportWa: string): string {
  const safeUser = username.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AI Shield Admin Console</title><style>${SHARED_CSS}
.layout{display:grid;grid-template-columns:220px 1fr;min-height:100vh}
.side{background:var(--side);border-right:1px solid var(--border);padding:16px 12px;display:flex;flex-direction:column;gap:6px}
.nav{background:transparent;border:0;color:var(--muted);text-align:left;padding:10px 12px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px}
.nav:hover{background:#0E2C50;color:var(--text)}.nav.active{background:var(--blue);color:#fff}
.main{padding:20px 24px;overflow-x:auto}
.modal-bg{position:fixed;inset:0;background:rgba(3,10,20,.78);display:flex;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal{width:100%;max-width:460px}
@media(max-width:780px){.layout{grid-template-columns:1fr}.side{flex-direction:row;flex-wrap:wrap}}
</style></head><body>
<div class="layout">
  <aside class="side">
    <div class="row" style="padding:4px 6px 12px">${SHIELD_SVG}<div><div style="font-weight:700;font-size:14px">AI Shield</div><div class="muted" style="font-size:11px">License Admin</div></div></div>
    <button class="nav active" data-tab="overview">Overview</button>
    <button class="nav" data-tab="requests">Pending Requests</button>
    <button class="nav" data-tab="licenses">Licenses</button>
    <button class="nav" data-tab="audit">Audit History</button>
    <button class="nav" data-tab="security">Security Settings</button>
    <div style="flex:1"></div>
    <div class="card" style="padding:10px;font-size:11.5px">
      <div style="font-weight:600">${safeUser}</div>
      <div class="muted" style="font-size:10.5px">Ravi Patidar &bull; Made in India</div>
      <button class="btn btn-sec btn-sm" style="margin-top:8px;width:100%;justify-content:center" id="logoutBtn">Log Out</button>
    </div>
  </aside>
  <main class="main">
    <div id="tab-overview">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Overview</h2><button class="btn btn-green" onclick="openCreate()">+ Create License</button></div>
      <div class="kpi-grid" id="kpis"></div>
      <div class="card"><h3 style="margin:0 0 8px">Quick Info</h3><div class="muted">Single Cloudflare Worker (<code>ai-shield</code>) backed by D1 (<code>ai-shield-licenses</code>). All administrative operations require valid HttpOnly session cookies, CSRF tokens, and are recorded in Audit History. Customer WhatsApp support: <b>${supportWa}</b>.</div></div>
    </div>

    <div id="tab-requests" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Pending Activation &amp; Transfer Requests</h2><button class="btn btn-sec" onclick="loadRequests()">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Type</th><th>Customer</th><th>Device</th><th>Key / Date</th><th>Actions</th></tr></thead><tbody id="reqBody"></tbody></table></div>
    </div>

    <div id="tab-licenses" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Licenses</h2><div class="row"><input id="licSearch" placeholder="Search key, name, email, device..." style="width:240px"/><button class="btn btn-sec" onclick="loadLicenses()">Search</button><button class="btn btn-green" onclick="openCreate()">+ Create License</button></div></div>
      <div class="card"><table><thead><tr><th>License Key</th><th>Customer</th><th>Plan / Expiry</th><th>Status</th><th>Device</th><th>Actions</th></tr></thead><tbody id="licBody"></tbody></table></div>
    </div>

    <div id="tab-audit" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Administrative Audit History</h2><button class="btn btn-sec" onclick="loadAudit()">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th><th>Details</th></tr></thead><tbody id="auditBody"></tbody></table></div>
    </div>

    <div id="tab-security" class="hidden">
      <h2 style="margin:0 0 14px">Security Settings</h2>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px">
        <div class="card">
          <h3 style="margin:0 0 10px">Change Password</h3>
          <form id="pwForm">
            <div style="margin-bottom:10px"><label>Current Password</label><input id="curPw" type="password" required/></div>
            <div style="margin-bottom:10px"><label>New Password (min 10 characters)</label><input id="newPw" type="password" minlength="10" required/></div>
            <button class="btn btn-green">Update Password</button>
          </form>
        </div>
        <div class="card">
          <h3 style="margin:0 0 6px">Authenticator 2FA (Optional TOTP)</h3>
          <div id="totpState" class="muted" style="margin-bottom:10px">Loading...</div>
          <div class="row"><button class="btn" id="setupTotpBtn">Setup 2FA</button><button class="btn btn-red hidden" id="disableTotpBtn">Disable 2FA</button></div>
          <div id="totpSetupBox" class="hidden" style="margin-top:12px">
            <div class="muted">Secret (add to Google Authenticator / Authy):</div>
            <code id="totpSecret" style="display:block;word-break:break-all;margin:6px 0;padding:8px;background:var(--input);border-radius:6px;color:var(--green)"></code>
            <div class="muted" style="font-size:11px;word-break:break-all;margin-bottom:8px" id="totpUri"></div>
            <div class="row"><input id="totpVerify" maxlength="6" placeholder="Enter 6-digit code" style="width:150px"/><button class="btn btn-green" id="enableTotpBtn">Verify &amp; Enable</button></div>
          </div>
        </div>
      </div>
    </div>
  </main>
</div>

<div id="createModal" class="modal-bg hidden">
  <div class="modal card">
    <h3 style="margin:0 0 12px">Create New License</h3>
    <form id="createForm">
      <div style="margin-bottom:8px"><label>Customer Name *</label><input id="cName" required/></div>
      <div style="margin-bottom:8px"><label>Customer Email</label><input id="cEmail" type="email"/></div>
      <div style="margin-bottom:8px"><label>Customer Phone / WhatsApp</label><input id="cPhone" placeholder="+91..."/></div>
      <div class="row" style="margin-bottom:8px">
        <div style="flex:1"><label>Plan</label><select id="cPlan"><option value="lifetime">Lifetime</option><option value="annual">1 Year (365 days)</option><option value="monthly">30 Days</option><option value="custom">Custom Duration</option></select></div>
        <div style="width:130px"><label>Days (custom)</label><input id="cDays" type="number" min="1" max="3650" value="90"/></div>
      </div>
      <div style="margin-bottom:12px"><label>Notes</label><input id="cNotes"/></div>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn btn-sec" onclick="closeCreate()">Cancel</button><button class="btn btn-green">Create &amp; Issue Key</button></div>
    </form>
  </div>
</div>

<div id="toast" class="toast hidden"></div>
<script>
const CSRF=${JSON.stringify(csrfToken)};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.remove('hidden');setTimeout(()=>t.classList.add('hidden'),3600);}
async function api(path,opts={}){
  const h=Object.assign({'Content-Type':'application/json','X-CSRF-Token':CSRF},opts.headers||{});
  const r=await fetch(path,Object.assign({},opts,{headers:h}));
  if(r.status===401){location.replace('/admin');throw new Error('Session expired');}
  const d=await r.json();
  if(!r.ok) throw new Error(d.message||'Request failed');
  return d;
}
document.querySelectorAll('.nav').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.nav').forEach(x=>x.classList.remove('active'));b.classList.add('active');
  ['overview','requests','licenses','audit','security'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden',t!==b.dataset.tab));
  if(b.dataset.tab==='overview')loadOverview();
  if(b.dataset.tab==='requests')loadRequests();
  if(b.dataset.tab==='licenses')loadLicenses();
  if(b.dataset.tab==='audit')loadAudit();
  if(b.dataset.tab==='security')loadMe();
});
document.getElementById('logoutBtn').onclick=async()=>{await api('/admin/api/logout',{method:'POST'});location.replace('/admin');};
function openCreate(){document.getElementById('createModal').classList.remove('hidden');}
function closeCreate(){document.getElementById('createModal').classList.add('hidden');}
document.getElementById('createForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await api('/admin/api/licenses',{method:'POST',body:JSON.stringify({customerName:cName.value,customerEmail:cEmail.value,customerPhone:cPhone.value,planType:cPlan.value,durationDays:Number(cDays.value||90),notes:cNotes.value})});
    closeCreate();toast('Issued '+d.license.license_key);loadOverview();loadLicenses();
    if(navigator.clipboard) navigator.clipboard.writeText(d.license.license_key).catch(()=>{});
  }catch(ex){toast(ex.message);}
};
async function loadOverview(){
  const d=await api('/admin/api/overview');
  const items=[['Total Licenses',d.total,'#F3F7FC'],['Active',d.active,'#48E329'],['Pending Approvals',d.pendingRequests,'#FFB547'],['Lifetime',d.lifetime,'#0788F5'],['Expiring (7d)',d.expiringSoon,'#FFA259'],['Suspended / Revoked',d.suspendedOrRevoked,'#FF505A']];
  kpis.innerHTML=items.map(([l,v,c])=>'<div class="card"><div class="kpi-val" style="color:'+c+'">'+v+'</div><div class="muted">'+l+'</div></div>').join('');
}
async function loadRequests(){
  const d=await api('/admin/api/requests');
  reqBody.innerHTML=d.requests.length?d.requests.map(r=>'<tr><td><span class="badge b-pending">'+esc(r.request_type)+'</span></td><td><b>'+esc(r.customer_name)+'</b><div class="muted">'+esc(r.customer_email)+' '+esc(r.customer_phone)+'</div></td><td><code style="font-size:11px">'+esc((r.device_id||'').slice(0,16))+'...</code><div class="muted">'+esc(r.device_label)+'</div></td><td>'+esc(r.license_key||'(new)')+'<div class="muted">'+esc((r.created_at||'').slice(0,19).replace('T',' '))+'</div></td><td class="row"><button class="btn btn-green btn-sm" data-act="approve-life" data-id="'+esc(r.id)+'">Approve Lifetime</button><button class="btn btn-sm" data-act="approve-days" data-id="'+esc(r.id)+'">Approve Days</button><button class="btn btn-red btn-sm" data-act="reject-req" data-id="'+esc(r.id)+'">Reject</button></td></tr>').join(''):'<tr><td colspan="5" class="muted">No pending requests.</td></tr>';
}
async function approveReq(id,plan,days){try{const d=await api('/admin/api/requests/'+encodeURIComponent(id)+'/approve',{method:'POST',body:JSON.stringify({planType:plan,durationDays:days||null})});toast(d.message);loadRequests();loadOverview();}catch(ex){toast(ex.message);}}
function approveCustom(id){const n=prompt('Enter duration in days (e.g., 30, 90, 365):','365');if(n&&Number(n)>0)approveReq(id,'custom',Number(n));}
async function rejectReq(id){const note=prompt('Rejection note (optional):','');if(note===null)return;try{await api('/admin/api/requests/'+encodeURIComponent(id)+'/reject',{method:'POST',body:JSON.stringify({note})});toast('Request rejected.');loadRequests();}catch(ex){toast(ex.message);}}
async function loadLicenses(){
  const q=encodeURIComponent(licSearch.value.trim());
  const d=await api('/admin/api/licenses?q='+q);
  licBody.innerHTML=d.licenses.length?d.licenses.map(l=>{
    const cls='b-'+l.status;
    const exp=l.plan_type==='lifetime'?'Lifetime':(l.expires_at?l.expires_at.slice(0,10):'Unset');
    const waText=encodeURIComponent('AI Shield Total Security License Key: '+l.license_key+' ('+exp+'). Support: ${supportWa}');
    const waDigits=String(l.customer_phone||'').replace(/[^0-9]/g,'');
    const waBtn=waDigits?'<a class="btn btn-green btn-sm" target="_blank" rel="noopener" href="https://wa.me/'+waDigits+'?text='+waText+'">WA</a>':'';
    const trBtn=l.pending_transfer_device_id?'<button class="btn btn-sm" style="background:#806020" data-act="lic" data-sub="approve-transfer" data-id="'+esc(l.id)+'">Approve Transfer</button>':'';
    const toggleBtn=l.status==='active'?'<button class="btn btn-sec btn-sm" data-act="lic" data-sub="suspend" data-id="'+esc(l.id)+'">Suspend</button>':'<button class="btn btn-green btn-sm" data-act="lic" data-sub="reactivate" data-id="'+esc(l.id)+'">Activate</button>';
    return '<tr><td><code style="color:#48E329">'+esc(l.license_key)+'</code> <button class="btn btn-sec btn-sm" data-act="copy" data-key="'+esc(l.license_key)+'">Copy</button></td><td><b>'+esc(l.customer_name)+'</b><div class="muted">'+esc(l.customer_email)+' '+esc(l.customer_phone)+'</div></td><td>'+esc(l.plan_type)+'<div class="muted">'+esc(exp)+'</div></td><td><span class="badge '+cls+'">'+esc(l.status)+'</span></td><td><code style="font-size:11px">'+esc(l.bound_device_id?l.bound_device_id.slice(0,12)+'...':'Unbound')+'</code><div class="muted">'+esc(l.bound_device_label||'')+'</div></td><td class="row">'+waBtn+trBtn+'<button class="btn btn-sm" data-act="renew" data-id="'+esc(l.id)+'">Renew</button>'+toggleBtn+'<button class="btn btn-red btn-sm" data-act="revoke" data-id="'+esc(l.id)+'">Revoke</button></td></tr>';
  }).join(''):'<tr><td colspan="6" class="muted">No licenses found.</td></tr>';
}
document.addEventListener('click',e=>{
  const b=e.target.closest('button[data-act]');if(!b)return;
  const act=b.dataset.act,id=b.dataset.id;
  if(act==='approve-life')approveReq(id,'lifetime');
  else if(act==='approve-days')approveCustom(id);
  else if(act==='reject-req')rejectReq(id);
  else if(act==='copy'){if(navigator.clipboard)navigator.clipboard.writeText(b.dataset.key).then(()=>toast('Copied '+b.dataset.key)).catch(()=>toast('Copy failed'));}
  else if(act==='lic')licAct(id,b.dataset.sub);
  else if(act==='renew')renewLic(id);
  else if(act==='revoke'){if(confirm('Revoke license?'))licAct(id,'revoke');}
});
async function licAct(id,act){try{const d=await api('/admin/api/licenses/'+encodeURIComponent(id)+'/'+act,{method:'POST',body:'{}'});toast(d.message);loadLicenses();loadOverview();}catch(ex){toast(ex.message);}}
async function renewLic(id){const n=prompt('Add days (or type lifetime):','365');if(!n)return;const body=n.toLowerCase()==='lifetime'?{lifetime:true}:{days:Number(n)};try{const d=await api('/admin/api/licenses/'+encodeURIComponent(id)+'/renew',{method:'POST',body:JSON.stringify(body)});toast(d.message);loadLicenses();}catch(ex){toast(ex.message);}}
async function loadAudit(){
  const d=await api('/admin/api/audit');
  auditBody.innerHTML=d.logs.map(a=>'<tr><td class="muted">'+esc(a.timestamp.slice(0,19).replace('T',' '))+'</td><td>'+esc(a.actor)+'</td><td><b>'+esc(a.action)+'</b></td><td>'+esc(a.target)+'</td><td class="muted">'+esc(a.ip_address)+'</td><td class="muted">'+esc(a.details)+'</td></tr>').join('');
}
async function loadMe(){
  const d=await api('/admin/api/me');
  totpState.textContent=d.totpEnabled?'2FA is ENABLED on this account.':'2FA is currently disabled (optional).';
  disableTotpBtn.classList.toggle('hidden',!d.totpEnabled);
  setupTotpBtn.classList.toggle('hidden',d.totpEnabled);
}
pwForm.onsubmit=async e=>{
  e.preventDefault();
  try{const d=await api('/admin/api/security/change-password',{method:'POST',body:JSON.stringify({currentPassword:curPw.value,newPassword:newPw.value})});toast(d.message);curPw.value='';newPw.value='';}catch(ex){toast(ex.message);}
};
setupTotpBtn.onclick=async()=>{
  try{const d=await api('/admin/api/security/totp/setup',{method:'POST',body:'{}'});totpSecret.textContent=d.secret;totpUri.textContent=d.otpauthUri;totpSetupBox.classList.remove('hidden');}catch(ex){toast(ex.message);}
};
enableTotpBtn.onclick=async()=>{
  try{const d=await api('/admin/api/security/totp/enable',{method:'POST',body:JSON.stringify({secret:totpSecret.textContent.trim(),code:totpVerify.value.trim()})});toast(d.message);totpSetupBox.classList.add('hidden');loadMe();}catch(ex){toast(ex.message);}
};
disableTotpBtn.onclick=async()=>{
  const pw=prompt('Enter current password to disable 2FA:');if(!pw)return;
  try{const d=await api('/admin/api/security/totp/disable',{method:'POST',body:JSON.stringify({currentPassword:pw})});toast(d.message);loadMe();}catch(ex){toast(ex.message);}
};
loadOverview();
</script></body></html>`;
}
