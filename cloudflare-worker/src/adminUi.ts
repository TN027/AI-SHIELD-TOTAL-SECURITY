// Branded AI Shield Total Security HTML UI (Clean Public Homepage + Private Admin Login + Admin Console)

const SHARED_CSS = `
:root{--bg:#061426;--side:#071B33;--card:#0C2543;--border:#23496C;--green:#48E329;--blue:#0788F5;--text:#F3F7FC;--muted:#A7BDD3;--warn:#FFB547;--red:#FF505A;--input:#081C34}
*{box-sizing:border-box;font-family:"Segoe UI",system-ui,-apple-system,sans-serif}
body{margin:0;background:radial-gradient(circle at top right,#0D2D52 0%,var(--bg) 52%);color:var(--text);min-height:100vh}
a{color:#58B4FF;text-decoration:none}a:hover{text-decoration:underline}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px;box-shadow:0 14px 36px rgba(0,0,0,.38)}
.btn{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:600;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px}
.btn:hover{filter:brightness(1.12)}.btn:disabled{opacity:.65;cursor:not-allowed}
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
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.tricolor{display:inline-flex;width:20px;height:13px;border-radius:2px;overflow:hidden;border:1px solid rgba(255,255,255,.25);vertical-align:middle;flex-direction:column}
.tricolor i:nth-child(1){flex:1;background:#FF9933}.tricolor i:nth-child(2){flex:1;background:#fff}.tricolor i:nth-child(3){flex:1;background:#138808}
.hidden{display:none!important}
.toast{position:fixed;bottom:18px;right:18px;background:#0F3259;border:1px solid var(--green);color:var(--text);padding:10px 16px;border-radius:9px;box-shadow:0 10px 25px rgba(0,0,0,.45);z-index:99}
`;

const SHIELD_SVG = `<svg class="shield" viewBox="0 0 64 72" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="sg" x1="0" y1="0" x2="64" y2="72"><stop offset="0%" stop-color="#48E329"/><stop offset="100%" stop-color="#0A8F1E"/></linearGradient><linearGradient id="sb" x1="0" y1="0" x2="64" y2="72"><stop offset="0%" stop-color="#B8D4EE"/><stop offset="50%" stop-color="#0788F5"/><stop offset="100%" stop-color="#0B3B6B"/></linearGradient></defs><path d="M32 3L6 13v20c0 17.5 11.2 31.8 26 36 14.8-4.2 26-18.5 26-36V13L32 3z" fill="url(#sb)"/><path d="M32 8L11 16v17c0 14.7 9.1 26.8 21 30.6C43.9 59.8 53 47.7 53 33V16L32 8z" fill="url(#sg)"/><path d="M21 35l7.5 7.5L44 26" stroke="#fff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function escHtml(v: string): string {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

export function renderLandingPage(supportWa: string, waDigits: string): string {
  const safeWa = escHtml(supportWa);
  const safeDigits = escHtml(waDigits.replace(/[^0-9]/g, ""));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AI Shield Total Security</title><style>${SHARED_CSS}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.wrap{width:100%;max-width:540px;text-align:center}
.brand-head{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:14px}
.tagline{color:var(--green);font-weight:600;font-size:14px}
</style></head><body><main class="wrap">
<div class="card" style="padding:36px 28px">
  <div class="brand-head">
    ${SHIELD_SVG}
    <h1 style="margin:0;font-size:26px">AI Shield Total Security</h1>
    <div class="tagline">Smarter Protection. A Safer You.</div>
  </div>
  <p class="muted" style="line-height:1.65;font-size:14px;margin:0 0 8px">Official license activation and verification service for AI Shield Total Security.</p>
  <p style="line-height:1.6;font-size:13.5px;margin:0 0 22px;color:var(--text)">Activate your license directly inside the Windows application.</p>
  <div style="margin:0 0 22px">
    <div class="muted" style="margin-bottom:10px">WhatsApp Support: <b style="color:var(--text)">${safeWa}</b></div>
    <a class="btn btn-green" style="padding:11px 20px;font-size:14px" href="https://wa.me/${safeDigits}" target="_blank" rel="noopener noreferrer">WhatsApp Support</a>
  </div>
  <hr style="border:0;border-top:1px solid var(--border);margin:20px 0 16px"/>
  <div class="muted" style="line-height:1.7">
    Developed by <b style="color:var(--text)">Ravi Patidar</b><br/>
    <span class="tricolor" aria-hidden="true"><i></i><i></i><i></i></span> Made in India &bull; Made For India
  </div>
</div></main></body></html>`;
}

export function renderLoginPage(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta name="robots" content="noindex, nofollow, noarchive"/>
<title>Sign In — AI Shield</title><style>${SHARED_CSS}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.box{width:100%;max-width:400px}
.err{background:#3D181C;border:1px solid #872D35;color:#FFD0D4;padding:9px 12px;border-radius:8px;font-size:12.5px;margin-bottom:12px}
.pw-wrap{position:relative}
.pw-wrap input{padding-right:62px}
.pw-toggle{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:#102E52;border:1px solid var(--border);color:var(--muted);border-radius:6px;padding:3px 8px;font-size:11px;cursor:pointer}
.pw-toggle:hover{color:var(--text)}
</style></head><body>
<div class="box card" style="padding:28px">
  <div class="row" style="margin-bottom:18px">${SHIELD_SVG}<div><div style="font-size:18px;font-weight:700">AI Shield</div><div class="muted">Authorized Access Only</div></div></div>
  <div id="err" class="err hidden" role="alert"></div>
  <form id="f" autocomplete="off">
    <div style="margin-bottom:12px">
      <label for="u">Username</label>
      <input id="u" name="username" type="text" value="" required placeholder="Enter username" autocomplete="username"/>
    </div>
    <div style="margin-bottom:12px">
      <label for="p">Password</label>
      <div class="pw-wrap">
        <input id="p" name="password" type="password" value="" required placeholder="Enter password" autocomplete="current-password"/>
        <button type="button" id="togglePw" class="pw-toggle" aria-label="Show password">Show</button>
      </div>
    </div>
    <div id="totpWrap" class="hidden" style="margin-bottom:12px">
      <label for="t">Authenticator Code (6 digits)</label>
      <input id="t" name="totpCode" type="text" value="" inputmode="numeric" maxlength="6" placeholder="Enter 6-digit code" autocomplete="one-time-code"/>
    </div>
    <button id="submitBtn" type="submit" class="btn btn-green" style="width:100%;padding:11px">Sign In</button>
  </form>
</div>
<script>
const f=document.getElementById('f'),u=document.getElementById('u'),p=document.getElementById('p'),t=document.getElementById('t'),err=document.getElementById('err'),btn=document.getElementById('submitBtn'),tw=document.getElementById('totpWrap'),tp=document.getElementById('togglePw');
u.value='';p.value='';
tp.addEventListener('click',()=>{
  const show=p.type==='password';
  p.type=show?'text':'password';
  tp.textContent=show?'Hide':'Show';
  tp.setAttribute('aria-label',show?'Hide password':'Show password');
});
f.addEventListener('submit',async e=>{
  e.preventDefault();err.classList.add('hidden');btn.disabled=true;btn.textContent='Signing in...';
  try{
    const r=await fetch('/admin/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u.value.trim(),password:p.value,totpCode:t.value.trim()})});
    const d=await r.json();
    if(r.ok&&d.ok){location.replace('/admin');return;}
    if(d.totpRequired){tw.classList.remove('hidden');}
    err.textContent=d.message||'Invalid username or password.';err.classList.remove('hidden');
  }catch{err.textContent='Unable to reach server. Please retry.';err.classList.remove('hidden');}
  finally{btn.disabled=false;btn.textContent='Sign In';}
});
</script></body></html>`;
}

export function renderAdminDashboard(csrfToken: string, supportWa: string): string {
  const safeWa = escHtml(supportWa);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta name="robots" content="noindex, nofollow, noarchive"/>
<title>AI Shield Management Console</title><style>${SHARED_CSS}
.layout{display:grid;grid-template-columns:220px 1fr;min-height:100vh}
.side{background:var(--side);border-right:1px solid var(--border);padding:16px 12px;display:flex;flex-direction:column;gap:5px}
.nav{background:transparent;border:0;color:var(--muted);text-align:left;padding:9px 12px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px}
.nav:hover{background:#0E2C50;color:var(--text)}.nav.active{background:var(--blue);color:#fff}
.main{padding:20px 24px;overflow-x:auto}
.modal-bg{position:fixed;inset:0;background:rgba(3,10,20,.78);display:flex;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal{width:100%;max-width:480px}
.keybox{font-family:Consolas,monospace;font-size:16px;color:var(--green);background:var(--input);border:1px solid #297B23;border-radius:8px;padding:12px;text-align:center;letter-spacing:.06em;user-select:all}
@media(max-width:820px){.layout{grid-template-columns:1fr}.side{flex-direction:row;flex-wrap:wrap}}
</style></head><body>
<div class="layout">
  <aside class="side">
    <div class="row" style="padding:4px 6px 12px">${SHIELD_SVG}<div><div style="font-weight:700;font-size:14px">AI Shield</div><div class="muted" style="font-size:11px">License Console</div></div></div>
    <button class="nav active" data-tab="overview">Overview</button>
    <button class="nav" data-tab="requests">Pending Approvals</button>
    <button class="nav" data-tab="licenses">Licenses</button>
    <button class="nav" data-tab="devices">Registered Devices</button>
    <button class="nav" data-tab="customers">Customers</button>
    <button class="nav" data-tab="audit">Audit History</button>
    <button class="nav" data-tab="security">Security Settings</button>
    <div style="flex:1"></div>
    <div class="card" style="padding:10px;font-size:11.5px">
      <div style="font-weight:600">Administrator</div>
      <div class="muted" style="font-size:10.5px">Ravi Patidar &bull; Made in India</div>
      <button class="btn btn-sec btn-sm" style="margin-top:8px;width:100%" id="logoutBtn">Log Out</button>
    </div>
  </aside>
  <main class="main">
    <div id="tab-overview">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Overview</h2><button class="btn btn-green" data-act="open-create">+ Generate License</button></div>
      <div class="kpi-grid" id="kpis"></div>
      <div class="card"><h3 style="margin:0 0 8px">Security Posture</h3><div class="muted" style="line-height:1.6">License keys are stored exclusively as salted HMAC-SHA256 hashes with masked suffixes. Signed entitlements use ECDSA P-256 (ES256). Customer WhatsApp support: <b>${safeWa}</b>.</div></div>
    </div>

    <div id="tab-requests" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Pending Approvals &amp; Device Transfers</h2><button class="btn btn-sec" data-act="reload-requests">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Type</th><th>Customer</th><th>Device</th><th>License</th><th>Actions</th></tr></thead><tbody id="reqBody"></tbody></table></div>
    </div>

    <div id="tab-licenses" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Licenses</h2><div class="row"><input id="licSearch" placeholder="Search name, email, phone, device, suffix..." style="width:260px"/><button class="btn btn-sec" data-act="reload-licenses">Search</button><button class="btn btn-green" data-act="open-create">+ Generate License</button></div></div>
      <div class="card"><table><thead><tr><th>Masked Key</th><th>Customer</th><th>Plan / Expiry</th><th>Status</th><th>Bound Device</th><th>Actions</th></tr></thead><tbody id="licBody"></tbody></table></div>
    </div>

    <div id="tab-devices" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Registered Devices</h2><button class="btn btn-sec" data-act="reload-devices">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Device ID</th><th>Label</th><th>Customer</th><th>License</th><th>Activated / Last Seen</th><th>Actions</th></tr></thead><tbody id="devBody"></tbody></table></div>
    </div>

    <div id="tab-customers" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Customers</h2><button class="btn btn-sec" data-act="reload-customers">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Customer</th><th>Contact</th><th>Licenses</th><th>Active</th><th>Actions</th></tr></thead><tbody id="custBody"></tbody></table></div>
    </div>

    <div id="tab-audit" class="hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px"><h2 style="margin:0">Audit History</h2><button class="btn btn-sec" data-act="reload-audit">Refresh</button></div>
      <div class="card"><table><thead><tr><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th><th>Details</th></tr></thead><tbody id="auditBody"></tbody></table></div>
    </div>

    <div id="tab-security" class="hidden">
      <h2 style="margin:0 0 14px">Security Settings</h2>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px">
        <div class="card">
          <h3 style="margin:0 0 10px">Change Password</h3>
          <form id="pwForm">
            <div style="margin-bottom:10px"><label for="curPw">Current Password</label><input id="curPw" type="password" required autocomplete="current-password"/></div>
            <div style="margin-bottom:10px"><label for="newPw">New Password (min 10 characters)</label><input id="newPw" type="password" minlength="10" required autocomplete="new-password"/></div>
            <button type="submit" class="btn btn-green">Update Password</button>
          </form>
        </div>
        <div class="card">
          <h3 style="margin:0 0 6px">Authenticator 2FA (Optional TOTP)</h3>
          <div id="totpState" class="muted" style="margin-bottom:10px">Loading...</div>
          <div class="row"><button class="btn" id="setupTotpBtn">Setup 2FA</button><button class="btn btn-red hidden" id="disableTotpBtn">Disable 2FA</button></div>
          <div id="totpSetupBox" class="hidden" style="margin-top:12px">
            <div class="muted">Secret (add to authenticator app):</div>
            <code id="totpSecret" style="display:block;word-break:break-all;margin:6px 0;padding:8px;background:var(--input);border-radius:6px;color:var(--green)"></code>
            <div class="muted" style="font-size:11px;word-break:break-all;margin-bottom:8px" id="totpUri"></div>
            <div class="row"><input id="totpVerify" maxlength="6" placeholder="6-digit code" style="width:150px"/><button class="btn btn-green" id="enableTotpBtn">Verify &amp; Enable</button></div>
          </div>
        </div>
      </div>
    </div>
  </main>
</div>

<div id="createModal" class="modal-bg hidden">
  <div class="modal card">
    <h3 style="margin:0 0 12px">Generate New License</h3>
    <form id="createForm">
      <div style="margin-bottom:8px"><label for="cName">Customer Name *</label><input id="cName" required/></div>
      <div style="margin-bottom:8px"><label for="cEmail">Customer Email</label><input id="cEmail" type="email"/></div>
      <div style="margin-bottom:8px"><label for="cPhone">Customer Phone / WhatsApp</label><input id="cPhone" placeholder="+91..."/></div>
      <div class="row" style="margin-bottom:8px">
        <div style="flex:1"><label for="cPlan">Plan</label><select id="cPlan"><option value="lifetime">Lifetime</option><option value="yearly">Yearly (365 days)</option><option value="monthly">Monthly (30 days)</option><option value="custom">Custom Duration</option></select></div>
        <div style="width:130px"><label for="cDays">Days (custom)</label><input id="cDays" type="number" min="1" max="3650" value="90"/></div>
      </div>
      <div style="margin-bottom:12px"><label for="cNotes">Notes</label><input id="cNotes"/></div>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn btn-sec" data-act="close-create">Cancel</button><button type="submit" class="btn btn-green">Generate Key</button></div>
    </form>
  </div>
</div>

<div id="issuedModal" class="modal-bg hidden">
  <div class="modal card">
    <h3 style="margin:0 0 8px;color:var(--green)">License Key Generated</h3>
    <p class="muted" style="margin:0 0 10px">Copy or send this key now. For security, only an HMAC-SHA256 hash and masked suffix are stored in the database.</p>
    <div id="issuedKeyBox" class="keybox" style="margin-bottom:12px"></div>
    <div class="row" style="justify-content:flex-end">
      <button type="button" class="btn btn-sec" data-act="copy-issued">Copy License Key</button>
      <a id="issuedWaLink" class="btn btn-green hidden" target="_blank" rel="noopener noreferrer">Send via WhatsApp</a>
      <button type="button" class="btn" data-act="close-issued">Done</button>
    </div>
  </div>
</div>

<div id="editCustModal" class="modal-bg hidden">
  <div class="modal card">
    <h3 style="margin:0 0 12px">Edit Customer &amp; Notes</h3>
    <form id="editCustForm">
      <input id="eLicId" type="hidden"/>
      <div style="margin-bottom:8px"><label for="eName">Customer Name *</label><input id="eName" required/></div>
      <div style="margin-bottom:8px"><label for="eEmail">Customer Email</label><input id="eEmail" type="email"/></div>
      <div style="margin-bottom:8px"><label for="ePhone">Customer Phone / WhatsApp</label><input id="ePhone"/></div>
      <div style="margin-bottom:12px"><label for="eNotes">Notes</label><input id="eNotes"/></div>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn btn-sec" data-act="close-edit">Cancel</button><button type="submit" class="btn btn-green">Save Changes</button></div>
    </form>
  </div>
</div>

<div id="toast" class="toast hidden"></div>
<script>
const CSRF=${JSON.stringify(csrfToken)};
const SUPPORT_WA=${JSON.stringify(supportWa)};
let lastIssuedKey='';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.remove('hidden');setTimeout(()=>t.classList.add('hidden'),3800);}
async function api(path,opts={}){
  const h=Object.assign({'Content-Type':'application/json','X-CSRF-Token':CSRF},opts.headers||{});
  const r=await fetch(path,Object.assign({},opts,{headers:h}));
  if(r.status===401){location.replace('/admin');throw new Error('Session expired');}
  const d=await r.json();
  if(!r.ok) throw new Error(d.message||'Request failed');
  return d;
}
function showTab(tab){
  document.querySelectorAll('.nav').forEach(x=>x.classList.toggle('active',x.dataset.tab===tab));
  ['overview','requests','licenses','devices','customers','audit','security'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden',t!==tab));
  if(tab==='overview')loadOverview();
  if(tab==='requests')loadRequests();
  if(tab==='licenses')loadLicenses();
  if(tab==='devices')loadDevices();
  if(tab==='customers')loadCustomers();
  if(tab==='audit')loadAudit();
  if(tab==='security')loadMe();
}
document.querySelectorAll('.nav').forEach(b=>b.addEventListener('click',()=>showTab(b.dataset.tab)));
document.getElementById('logoutBtn').onclick=async()=>{await api('/admin/api/logout',{method:'POST'});location.replace('/admin');};
document.getElementById('createForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await api('/admin/api/licenses',{method:'POST',body:JSON.stringify({customerName:cName.value,customerEmail:cEmail.value,customerPhone:cPhone.value,planType:cPlan.value,durationDays:Number(cDays.value||90),notes:cNotes.value})});
    document.getElementById('createModal').classList.add('hidden');
    lastIssuedKey=d.plainLicenseKey;
    document.getElementById('issuedKeyBox').textContent=lastIssuedKey;
    const digits=String(d.license.customer_phone||'').replace(/[^0-9]/g,'');
    const wa=document.getElementById('issuedWaLink');
    if(digits){
      const exp=d.license.plan_type==='lifetime'?'Lifetime':(d.license.expires_at?d.license.expires_at.slice(0,10):d.license.plan_type);
      wa.href='https://wa.me/'+digits+'?text='+encodeURIComponent('AI Shield Total Security License Key: '+lastIssuedKey+' ('+exp+'). Activate inside the Windows app. Support: '+SUPPORT_WA);
      wa.classList.remove('hidden');
    }else{wa.classList.add('hidden');}
    document.getElementById('issuedModal').classList.remove('hidden');
    e.target.reset();loadOverview();loadLicenses();
  }catch(ex){toast(ex.message);}
};
document.getElementById('editCustForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await api('/admin/api/licenses/'+encodeURIComponent(eLicId.value)+'/customer',{method:'POST',body:JSON.stringify({customerName:eName.value,customerEmail:eEmail.value,customerPhone:ePhone.value,notes:eNotes.value})});
    document.getElementById('editCustModal').classList.add('hidden');
    toast(d.message);loadLicenses();loadCustomers();
  }catch(ex){toast(ex.message);}
};
async function loadOverview(){
  const d=await api('/admin/api/overview');
  const items=[['Total Licenses',d.total,'#F3F7FC'],['Active',d.active,'#48E329'],['Registered Devices',d.registeredDevices,'#0788F5'],['Pending Approvals',d.pendingRequests,'#FFB547'],['Lifetime',d.lifetime,'#48E329'],['Expiring (7d)',d.expiringSoon,'#FFA259'],['Suspended / Revoked',d.suspendedOrRevoked,'#FF505A']];
  kpis.innerHTML=items.map(([l,v,c])=>'<div class="card"><div class="kpi-val" style="color:'+c+'">'+v+'</div><div class="muted">'+l+'</div></div>').join('');
}
async function loadRequests(){
  const d=await api('/admin/api/requests');
  reqBody.innerHTML=d.requests.length?d.requests.map(r=>'<tr><td><span class="badge b-pending">'+esc(r.request_type)+'</span></td><td><b>'+esc(r.customer_name)+'</b><div class="muted">'+esc(r.customer_email)+' '+esc(r.customer_phone)+'</div></td><td><code style="font-size:11px">'+esc((r.device_id||'').slice(0,16))+'...</code><div class="muted">'+esc(r.device_label)+'</div></td><td><code>'+esc(r.key_masked||'—')+'</code><div class="muted">'+esc((r.created_at||'').slice(0,19).replace('T',' '))+'</div></td><td class="row"><button class="btn btn-green btn-sm" data-act="approve-req" data-id="'+esc(r.id)+'">Approve Device</button><button class="btn btn-red btn-sm" data-act="reject-req" data-id="'+esc(r.id)+'">Reject</button></td></tr>').join(''):'<tr><td colspan="5" class="muted">No pending approvals.</td></tr>';
}
async function loadLicenses(){
  const q=encodeURIComponent(licSearch.value.trim());
  const d=await api('/admin/api/licenses?q='+q);
  licBody.innerHTML=d.licenses.length?d.licenses.map(l=>{
    const cls='b-'+l.status;
    const exp=l.plan_type==='lifetime'?'Lifetime':(l.expires_at?l.expires_at.slice(0,10):(l.duration_days?l.duration_days+'d on first bind':'Unset'));
    const trBtn=l.pending_transfer_device_id?'<button class="btn btn-sm" style="background:#806020" data-act="lic" data-sub="approve-transfer" data-id="'+esc(l.id)+'">Approve Transfer</button>':'';
    const resetBtn=l.bound_device_id?'<button class="btn btn-sec btn-sm" data-act="reset-bind" data-id="'+esc(l.id)+'">Reset Device</button>':'';
    const toggleBtn=l.status==='active'?'<button class="btn btn-sec btn-sm" data-act="lic" data-sub="suspend" data-id="'+esc(l.id)+'">Suspend</button>':'<button class="btn btn-green btn-sm" data-act="lic" data-sub="reactivate" data-id="'+esc(l.id)+'">Resume</button>';
    return '<tr><td><code style="color:#48E329">'+esc(l.key_masked)+'</code> <button class="btn btn-sec btn-sm" data-act="copy" data-key="'+esc(l.key_masked)+'">Copy</button></td><td><b>'+esc(l.customer_name)+'</b><div class="muted">'+esc(l.customer_email)+' '+esc(l.customer_phone)+'</div></td><td>'+esc(l.plan_type)+'<div class="muted">'+esc(exp)+'</div></td><td><span class="badge '+cls+'">'+esc(l.status)+'</span></td><td><code style="font-size:11px">'+esc(l.bound_device_id?l.bound_device_id.slice(0,12)+'...':'Unbound')+'</code><div class="muted">'+esc(l.bound_device_label||'')+'</div></td><td class="row">'+trBtn+resetBtn+'<button class="btn btn-sec btn-sm" data-act="edit-cust" data-id="'+esc(l.id)+'" data-name="'+esc(l.customer_name)+'" data-email="'+esc(l.customer_email)+'" data-phone="'+esc(l.customer_phone)+'" data-notes="'+esc(l.notes)+'">Edit</button><button class="btn btn-sm" data-act="renew" data-id="'+esc(l.id)+'">Renew</button>'+toggleBtn+'<button class="btn btn-red btn-sm" data-act="revoke" data-id="'+esc(l.id)+'">Revoke</button></td></tr>';
  }).join(''):'<tr><td colspan="6" class="muted">No licenses found.</td></tr>';
}
async function loadDevices(){
  const d=await api('/admin/api/devices');
  devBody.innerHTML=d.devices.length?d.devices.map(l=>'<tr><td><code style="font-size:11px;color:#48E329">'+esc(l.bound_device_id.slice(0,20))+'...</code></td><td>'+esc(l.bound_device_label||'—')+'</td><td><b>'+esc(l.customer_name)+'</b></td><td><code>'+esc(l.key_masked)+'</code><div class="muted">'+esc(l.status)+'</div></td><td class="muted">Act: '+esc((l.activated_at||'—').slice(0,19).replace('T',' '))+'<br/>Seen: '+esc((l.last_verified_at||'—').slice(0,19).replace('T',' '))+'</td><td class="row"><button class="btn btn-sec btn-sm" data-act="reset-bind" data-id="'+esc(l.id)+'">Reset Binding</button><button class="btn btn-sm" data-act="manual-transfer" data-id="'+esc(l.id)+'">Transfer Device</button></td></tr>').join(''):'<tr><td colspan="6" class="muted">No registered devices yet.</td></tr>';
}
async function loadCustomers(){
  const d=await api('/admin/api/customers');
  custBody.innerHTML=d.customers.length?d.customers.map(c=>{
    const digits=String(c.customer_phone||'').replace(/[^0-9]/g,'');
    const wa=digits?'<a class="btn btn-green btn-sm" target="_blank" rel="noopener noreferrer" href="https://wa.me/'+digits+'">WhatsApp</a>':'';
    return '<tr><td><b>'+esc(c.customer_name)+'</b></td><td class="muted">'+esc(c.customer_email||'—')+'<br/>'+esc(c.customer_phone||'—')+'</td><td>'+c.total_licenses+'</td><td>'+c.active_licenses+'</td><td class="row">'+wa+'<button class="btn btn-sec btn-sm" data-act="filter-lic" data-q="'+esc(c.customer_name)+'">View Licenses</button></td></tr>';
  }).join(''):'<tr><td colspan="5" class="muted">No customers yet.</td></tr>';
}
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
async function licAct(id,act,body={}){try{const d=await api('/admin/api/licenses/'+encodeURIComponent(id)+'/'+act,{method:'POST',body:JSON.stringify(body)});toast(d.message);loadOverview();if(!document.getElementById('tab-licenses').classList.contains('hidden'))loadLicenses();if(!document.getElementById('tab-devices').classList.contains('hidden'))loadDevices();}catch(ex){toast(ex.message);}}
document.addEventListener('click',async e=>{
  const b=e.target.closest('button[data-act]');if(!b)return;
  const act=b.dataset.act,id=b.dataset.id;
  if(act==='open-create')document.getElementById('createModal').classList.remove('hidden');
  else if(act==='close-create')document.getElementById('createModal').classList.add('hidden');
  else if(act==='close-issued')document.getElementById('issuedModal').classList.add('hidden');
  else if(act==='close-edit')document.getElementById('editCustModal').classList.add('hidden');
  else if(act==='copy-issued'){if(navigator.clipboard)navigator.clipboard.writeText(lastIssuedKey).then(()=>toast('License key copied!')).catch(()=>toast('Copy failed'));}
  else if(act==='reload-requests')loadRequests();
  else if(act==='reload-licenses')loadLicenses();
  else if(act==='reload-devices')loadDevices();
  else if(act==='reload-customers')loadCustomers();
  else if(act==='reload-audit')loadAudit();
  else if(act==='approve-req'){try{const d=await api('/admin/api/requests/'+encodeURIComponent(id)+'/approve',{method:'POST',body:'{}'});toast(d.message);loadRequests();loadOverview();}catch(ex){toast(ex.message);}}
  else if(act==='reject-req'){const note=prompt('Rejection note (optional):','');if(note===null)return;try{await api('/admin/api/requests/'+encodeURIComponent(id)+'/reject',{method:'POST',body:JSON.stringify({note})});toast('Request rejected.');loadRequests();}catch(ex){toast(ex.message);}}
  else if(act==='copy'){if(navigator.clipboard)navigator.clipboard.writeText(b.dataset.key).then(()=>toast('Copied '+b.dataset.key)).catch(()=>toast('Copy failed'));}
  else if(act==='lic')licAct(id,b.dataset.sub);
  else if(act==='reset-bind'){if(confirm('Unbind the current PC so this license can be activated on a new PC?'))licAct(id,'reset-device');}
  else if(act==='manual-transfer'){const nd=prompt('Enter new hardware Device ID (64 hex chars):','');if(!nd)return;const nl=prompt('New device label (optional):','')||'';licAct(id,'transfer-device',{newDeviceId:nd.trim(),newDeviceLabel:nl.trim()});}
  else if(act==='edit-cust'){eLicId.value=id;eName.value=b.dataset.name;eEmail.value=b.dataset.email;ePhone.value=b.dataset.phone;eNotes.value=b.dataset.notes;document.getElementById('editCustModal').classList.remove('hidden');}
  else if(act==='renew'){const n=prompt('Extend days (e.g. 30, 365) or type lifetime:','365');if(!n)return;licAct(id,'renew',n.toLowerCase()==='lifetime'?{lifetime:true}:{days:Number(n)});}
  else if(act==='revoke'){if(confirm('Revoke license permanently?'))licAct(id,'revoke');}
  else if(act==='filter-lic'){licSearch.value=b.dataset.q;showTab('licenses');}
});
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
