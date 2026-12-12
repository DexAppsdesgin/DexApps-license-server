// Dex Apps – license & device-management server (Cloudflare Worker + D1).
//
// CHƯA DEPLOY, CHƯA TEST THẬT (môi trường soạn file này không có mạng để chạy thử). Coi đây là
// bản nháp đúng giao thức, không phải hàng đã chạy — tự deploy, test bằng curl, rồi mới dùng.
//
// Việc này làm được: 1 chỗ xem/ban/gỡ ban toàn bộ Device ID + key đã phát cho khách, không cần
// mở từng app hay sửa IPA. Việc này KHÔNG làm được: ngăn người đủ rành patch app để lờ đi câu
// trả lời "revoked" của server — xem OnlineLicense.swift, phần "nói thật về giới hạn".
//
// ĐỔI SO VỚI THIẾT KẾ BAN ĐẦU (đọc kỹ trước khi làm theo): license-worker bản trước chỉ thu hồi
// theo keyHash qua KV, KHÔNG issue được key (khoá bí mật ký key kích hoạt — ACTIVATION_PRIVKEY —
// trước giờ chỉ nằm trong trình duyệt lúc mở dex-keygen.html, CHỦ ĐÍCH không đụng mạng). Worker
// này cho phép issue thẳng từ server, nghĩa là khoá bí mật đó phải nằm trên server (secret của
// Worker) — tiện quản lý tập trung, NHƯNG đổi mô hình "khoá ký không bao giờ chạm mạng" sang
// "khoá ký nằm trên Cloudflare, chỉ mình bạn (ADMIN_TOKEN) gọi được". Nếu không muốn đánh đổi
// này: cứ dùng dex-keygen.html để ký key như cũ (hoàn toàn offline), và chỉ dùng worker này cho
// phần ban/thu hồi/theo dõi (bỏ qua mục "Issue key" trong trang quản trị, không set secret
// ACTIVATION_PRIVKEY_PKCS8_B64 — thiếu secret này thì /admin/issue tự báo lỗi, không crash).
//
// Việc cần làm trước khi dùng — xem thêm server/license-worker/README.md:
// 1. `wrangler d1 create dexapps-license` → dán database_id vào wrangler.toml.
// 2. `wrangler d1 execute dexapps-license --remote --file=schema.sql`.
// 3. Cặp khóa SERVER (ký phản hồi /v1/validate — KHÁC khóa kích hoạt):
//      node -e "const{generateKeyPairSync}=require('crypto');const{publicKey,privateKey}=
//      generateKeyPairSync('ed25519');console.log('pub',publicKey.export({type:'spki',format:'der'})
//      .slice(-32).toString('hex'));console.log('priv',privateKey.export({type:'pkcs8',format:'der'})
//      .slice(-32).toString('hex'))"
//    pub → dán vào OnlineLicense.serverPublicKeyHex trong app. priv → `wrangler secret put
//    SERVER_PRIVATE_KEY_HEX`.
// 4. (Tuỳ chọn — chỉ nếu muốn issue key từ trang quản trị) Mở dex-keygen.html → ô "Sao lưu / khôi
//    phục" → copy giá trị `priv` trong JSON → `wrangler secret put ACTIVATION_PRIVKEY_PKCS8_B64`.
// 5. `wrangler secret put ADMIN_TOKEN` — tự chọn 1 chuỗi dài, ngẫu nhiên, dùng để đăng nhập trang
//    quản trị. KHÔNG dùng lại mật khẩu khác, không chia sẻ.
// 6. `wrangler deploy`. Vào `https://<worker>/admin`, dán ADMIN_TOKEN khi được hỏi.
// 7. Dán URL worker vào OnlineLicense.serverBaseURL trong app, build lại.

const ACTIVATION_MAGIC = "DEXAPPS1";
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DEVICE_ID_RE = /^[0-9A-F]{4}(-[0-9A-F]{4}){4}$/;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
}
function unauthorized() { return json({ error: "unauthorized" }, 401); }
function fromHex(h) { const a = new Uint8Array(h.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; }
function b64ToBytes(b64) { const bin = atob(b64); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
function b64url(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
async function sha256Hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}
// Cùng thuật toán formatKey() trong dex-keygen.html — PHẢI giống hệt, đổi 1 trong 2 nơi thì key lệch nhau.
function formatActivationKey(sigBytes) {
  let bits = 0, buf = 0, out = "";
  for (const b of sigBytes) {
    buf = (buf << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += BASE32_ALPHABET[(buf >> bits) & 31]; buf &= (1 << bits) - 1; }
  }
  if (bits > 0) out += BASE32_ALPHABET[(buf << (5 - bits)) & 31];
  return "Dexapps-" + out.match(/.{1,5}/g).join("-");
}
async function importEd25519PrivPkcs8B64(b64) {
  return crypto.subtle.importKey("pkcs8", b64ToBytes(b64), { name: "Ed25519" }, false, ["sign"]);
}
async function importEd25519PrivSeedHex(hex) {
  const seed = fromHex(hex);
  const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...seed]);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
}

function requireAdmin(req, env) {
  const auth = req.headers.get("Authorization") || "";
  return env.ADMIN_TOKEN && auth === `Bearer ${env.ADMIN_TOKEN}`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    // ---- public: app gọi mỗi lần xác thực lại (xem OnlineLicense.swift) ----
    if (url.pathname === "/v1/validate" && req.method === "POST") return handleValidate(req, env);

    // ---- admin: cần Authorization: Bearer <ADMIN_TOKEN> ----
    if (url.pathname.startsWith("/admin/")) {
      if (!requireAdmin(req, env)) return unauthorized();
      if (url.pathname === "/admin/issue" && req.method === "POST") return handleIssue(req, env);
      if (url.pathname === "/admin/ban" && req.method === "POST") return handleSetStatus(req, env, "banned");
      if (url.pathname === "/admin/unban" && req.method === "POST") return handleSetStatus(req, env, "active");
      if (url.pathname === "/admin/revokeKey" && req.method === "POST") return handleRevokeKey(req, env);
      if (url.pathname === "/admin/devices" && req.method === "GET") return handleListDevices(req, env);
      if (url.pathname.match(/^\/admin\/device\/.+/) && req.method === "GET") return handleDeviceDetail(req, env, url);
      return json({ error: "not found" }, 404);
    }

    // ---- trang quản trị (HTML tĩnh, tự nhập ADMIN_TOKEN, không có token nào nhúng sẵn ở đây) ----
    if (url.pathname === "/admin" || url.pathname === "/admin/") {
      return new Response(ADMIN_HTML, { headers: { "content-type": "text/html; charset=utf-8" } });
    }

    return json({ error: "not found" }, 404);
  }
};

// MARK: - /v1/validate (public)

async function handleValidate(req, env) {
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  const { deviceId, keyHash, nonce, appVersion } = body;
  if (!deviceId || !keyHash || !nonce) return json({ error: "missing fields" }, 400);
  if (!env.SERVER_PRIVATE_KEY_HEX) return json({ error: "server chưa cấu hình SERVER_PRIVATE_KEY_HEX" }, 500);

  const now = Math.floor(Date.now() / 1000);
  const country = req.headers.get("CF-IPCountry") || null;

  const device = await env.DB.prepare("SELECT status FROM devices WHERE device_id = ?").bind(deviceId).first();
  const keyRow = await env.DB.prepare("SELECT revoked FROM keys WHERE key_hash = ?").bind(keyHash).first();

  // Ghi nhận "đã thấy" thiết bị này (kể cả thiết bị chưa từng issue qua /admin/issue — vd. khách
  // kích hoạt bằng key ký offline qua dex-keygen.html từ trước khi có hệ thống này). Không tự tạo
  // bản ghi key — chỉ /admin/issue hoặc admin tự thêm mới biết "key nào ứng với khách nào".
  if (device) {
    await env.DB.prepare("UPDATE devices SET last_seen_at=?, last_app_version=?, last_country=? WHERE device_id=?")
      .bind(now, appVersion || null, country, deviceId).run();
  } else {
    await env.DB.prepare(
      "INSERT INTO devices (device_id, status, created_at, last_seen_at, last_app_version, last_country) VALUES (?,?,?,?,?,?)"
    ).bind(deviceId, "active", now, now, appVersion || null, country).run();
  }

  const banned = device && device.status === "banned";
  const keyRevoked = keyRow && keyRow.revoked === 1;
  const status = (banned || keyRevoked) ? "revoked" : "ok";

  const message = `${status}|${nonce}|${keyHash}|${now}`;
  const priv = await importEd25519PrivSeedHex(env.SERVER_PRIVATE_KEY_HEX);
  const sig = await crypto.subtle.sign("Ed25519", priv, new TextEncoder().encode(message));
  return json({ status, nonce, keyHash, ts: now, sig: b64url(sig) });
}

// MARK: - /admin/issue — tạo key kích hoạt mới cho 1 Device ID

async function handleIssue(req, env) {
  if (!env.ACTIVATION_PRIVKEY_PKCS8_B64) {
    return json({ error: "server chưa có ACTIVATION_PRIVKEY_PKCS8_B64 — xem ghi chú đầu worker.js, hoặc tiếp tục ký key bằng dex-keygen.html như cũ" }, 400);
  }
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  let deviceId = String(body.deviceId || "").trim().toUpperCase();
  if (!DEVICE_ID_RE.test(deviceId)) return json({ error: "deviceId sai định dạng (XXXX-XXXX-XXXX-XXXX-XXXX)" }, 400);

  const priv = await importEd25519PrivPkcs8B64(env.ACTIVATION_PRIVKEY_PKCS8_B64);
  const msg = new TextEncoder().encode(`${ACTIVATION_MAGIC}|${deviceId}`);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", priv, msg));
  const key = formatActivationKey(sig);
  const keyHash = await sha256Hex(key);
  const now = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    "INSERT INTO devices (device_id, customer_name, note, status, created_at) VALUES (?,?,?,'active',?) " +
    "ON CONFLICT(device_id) DO UPDATE SET customer_name=excluded.customer_name, note=COALESCE(excluded.note, devices.note)"
  ).bind(deviceId, body.customerName || null, body.note || null, now).run();
  await env.DB.prepare("INSERT INTO keys (key_hash, device_id, label, issued_at, revoked) VALUES (?,?,?,?,0)")
    .bind(keyHash, deviceId, body.label || null, now).run();

  return json({ deviceId, key, keyHash });
}

// MARK: - /admin/ban, /admin/unban

async function handleSetStatus(req, env, status) {
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  const deviceId = String(body.deviceId || "").trim().toUpperCase();
  if (!DEVICE_ID_RE.test(deviceId)) return json({ error: "deviceId sai định dạng" }, 400);
  const now = Math.floor(Date.now() / 1000);
  const r = await env.DB.prepare("UPDATE devices SET status=?, banned_at=? WHERE device_id=?")
    .bind(status, status === "banned" ? now : null, deviceId).run();
  if (r.meta.changes === 0) return json({ error: "không tìm thấy thiết bị này (chưa từng issue key / validate)" }, 404);
  return json({ ok: true, deviceId, status });
}

// MARK: - /admin/revokeKey — thu hồi 1 key cụ thể mà KHÔNG ban cả thiết bị

async function handleRevokeKey(req, env) {
  let body;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  if (!body.keyHash) return json({ error: "missing keyHash" }, 400);
  const r = await env.DB.prepare("UPDATE keys SET revoked=1 WHERE key_hash=?").bind(body.keyHash).run();
  if (r.meta.changes === 0) return json({ error: "không tìm thấy key này" }, 404);
  return json({ ok: true });
}

// MARK: - /admin/devices?q=... — tìm theo Device ID hoặc tên khách

async function handleListDevices(req, env) {
  const url = new URL(req.url);
  const q = (url.searchParams.get("q") || "").trim();
  const stmt = q
    ? env.DB.prepare("SELECT * FROM devices WHERE device_id LIKE ? OR customer_name LIKE ? ORDER BY last_seen_at DESC LIMIT 200")
        .bind(`%${q}%`, `%${q}%`)
    : env.DB.prepare("SELECT * FROM devices ORDER BY last_seen_at DESC LIMIT 200");
  const { results } = await stmt.all();
  return json({ devices: results });
}

async function handleDeviceDetail(req, env, url) {
  const deviceId = decodeURIComponent(url.pathname.split("/").pop());
  const device = await env.DB.prepare("SELECT * FROM devices WHERE device_id=?").bind(deviceId).first();
  if (!device) return json({ error: "không tìm thấy" }, 404);
  const { results: keys } = await env.DB.prepare("SELECT key_hash, label, issued_at, revoked FROM keys WHERE device_id=? ORDER BY issued_at DESC").bind(deviceId).all();
  return json({ device, keys });
}

// MARK: - Trang quản trị (1 file HTML tĩnh, không build step). Đăng nhập = dán ADMIN_TOKEN, lưu
// tạm ở sessionStorage (mất khi đóng tab, không phải localStorage) — chỉ dùng trên máy riêng của
// bạn, không mở trang này trên máy lạ rồi dán token.
const ADMIN_HTML = `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dex Apps — quản lý key / thiết bị</title>
<style>
body{font-family:-apple-system,system-ui,sans-serif;background:#0b0b0d;color:#eee;margin:0;padding:20px}
h1{font-size:18px} input,button,textarea{font-size:14px;padding:8px;border-radius:8px;border:1px solid #333;background:#1a1a1d;color:#eee}
button{cursor:pointer;background:#e9471a;border:none;color:#fff;font-weight:600}
button.sec{background:#2a2a2e} button.danger{background:#a62222}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13px} td,th{padding:7px 8px;border-bottom:1px solid #222;text-align:left}
.badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.badge.active{background:#1d3a1d;color:#7fdc7f} .badge.banned{background:#3a1d1d;color:#ff8f8f}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
.card{background:#141416;border:1px solid #222;border-radius:12px;padding:14px;margin-bottom:14px}
small{color:#999}
</style></head>
<body>
<h1>Dex Apps — quản lý key / Device ID khách hàng</h1>
<div class="card" id="loginCard">
  <div class="row"><input id="token" type="password" placeholder="Dán ADMIN_TOKEN" style="flex:1;min-width:240px"><button onclick="login()">Đăng nhập</button></div>
  <small>Token chỉ lưu tạm trong tab này (sessionStorage) — đóng tab là mất, phải dán lại.</small>
</div>
<div id="app" style="display:none">
  <div class="card">
    <b>Tạo key mới cho thiết bị</b>
    <div class="row" style="margin-top:8px">
      <input id="issueDeviceId" placeholder="Device ID: XXXX-XXXX-XXXX-XXXX-XXXX" style="min-width:260px">
      <input id="issueCustomer" placeholder="Tên khách (tuỳ chọn)">
      <input id="issueLabel" placeholder="Ghi chú (tuỳ chọn)">
      <button onclick="issueKey()">Tạo key</button>
    </div>
    <textarea id="issueResult" readonly style="width:100%;height:60px;margin-top:8px;display:none"></textarea>
  </div>
  <div class="card">
    <div class="row"><input id="search" placeholder="Tìm Device ID hoặc tên khách" style="flex:1" oninput="debouncedSearch()"><button class="sec" onclick="loadDevices()">Tải lại</button></div>
    <table id="tbl"><thead><tr><th>Device ID</th><th>Khách</th><th>Trạng thái</th><th>Lần cuối</th><th>Bản app</th><th>Nước</th><th></th></tr></thead><tbody></tbody></table>
  </div>
</div>
<script>
let TOKEN = sessionStorage.getItem('dexAdminToken') || '';
function login(){ TOKEN = document.getElementById('token').value.trim(); if(!TOKEN) return;
  sessionStorage.setItem('dexAdminToken', TOKEN);
  document.getElementById('loginCard').style.display='none'; document.getElementById('app').style.display='block';
  loadDevices(); }
if (TOKEN){ document.getElementById('loginCard').style.display='none'; document.getElementById('app').style.display='block'; }
async function api(path, opts={}){
  const r = await fetch(path, {...opts, headers:{...(opts.headers||{}), 'Authorization':'Bearer '+TOKEN, 'Content-Type':'application/json'}});
  if (r.status===401){ alert('Token sai hoặc hết hạn — đăng nhập lại'); sessionStorage.removeItem('dexAdminToken'); location.reload(); return null; }
  return r.json();
}
async function issueKey(){
  const deviceId = document.getElementById('issueDeviceId').value.trim();
  const customerName = document.getElementById('issueCustomer').value.trim();
  const label = document.getElementById('issueLabel').value.trim();
  const res = await api('/admin/issue', {method:'POST', body: JSON.stringify({deviceId, customerName, label})});
  if (!res) return;
  const box = document.getElementById('issueResult'); box.style.display='block';
  box.value = res.error ? ('Lỗi: '+res.error) : ('Key cho '+res.deviceId+':\\n'+res.key);
  loadDevices();
}
let searchT;
function debouncedSearch(){ clearTimeout(searchT); searchT = setTimeout(loadDevices, 300); }
async function loadDevices(){
  const q = document.getElementById('search').value.trim();
  const res = await api('/admin/devices'+(q?('?q='+encodeURIComponent(q)):''));
  if (!res) return;
  const tb = document.querySelector('#tbl tbody'); tb.innerHTML = '';
  for (const d of res.devices){
    const tr = document.createElement('tr');
    const last = d.last_seen_at ? new Date(d.last_seen_at*1000).toLocaleString('vi-VN') : '—';
    tr.innerHTML = '<td>'+d.device_id+'</td><td>'+(d.customer_name||'')+'</td>'+
      '<td><span class="badge '+d.status+'">'+(d.status==='banned'?'Đã ban':'Hoạt động')+'</span></td>'+
      '<td>'+last+'</td><td>'+(d.last_app_version||'')+'</td><td>'+(d.last_country||'')+'</td><td></td>';
    const actionTd = tr.lastElementChild;
    const btn = document.createElement('button');
    btn.className = d.status==='banned' ? 'sec' : 'danger';
    btn.textContent = d.status==='banned' ? 'Gỡ ban' : 'Ban';
    btn.onclick = async () => {
      await api(d.status==='banned' ? '/admin/unban' : '/admin/ban', {method:'POST', body: JSON.stringify({deviceId:d.device_id})});
      loadDevices();
    };
    actionTd.appendChild(btn);
    tb.appendChild(tr);
  }
}
</script>
</body></html>`;
