/* ═══════════════════════════════════════════════
   MERCADO PÚBLICO DE DAVID · APP LOGIC
   ═══════════════════════════════════════════════ */

// ── Conexión Supabase (reemplaza con tus credenciales) ──
const SB_URL = 'https://hsdlcmqppkkyexuhdmwz.supabase.co';
const SB_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImhzZGxjbXFwcGtreWV4dWhkbXd6Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODI3NTk5NjgsImV4cCI6MjA5ODMzNTk2OH0.9_vUhHT3uRCCDDI4RkhK7NXhFhFtuHAPjbayiQhMIEo';

// ── State ──────────────────────────────────────
let arrData    = [];
let pstData    = [];
let prdData    = [];
let pagData    = [];
let secData    = [];
let puestoFilter = 'all';

// ── Supabase helpers ───────────────────────────
async function sb(table, opts = {}) {
  const { method = 'GET', filters = '', body = null,
          select = '*', order = '' } = opts;

  let url = `${SB_URL}/rest/v1/${table}?select=${select}`;
  if (filters) url += `&${filters}`;
  if (order)   url += `&order=${order}`;

  const h = {
    'Content-Type':  'application/json',
    'apikey':         SB_KEY,
    'Authorization': `Bearer ${SB_KEY}`,
    'Prefer': method === 'POST' ? 'return=representation' : 'return=minimal',
  };
  const cfg = { method, headers: h };
  if (body) cfg.body = JSON.stringify(body);

  try {
    const r = await fetch(url, cfg);
    if (!r.ok) { const e = await r.json().catch(()=>({})); throw new Error(e.message||`HTTP ${r.status}`); }
    const t = await r.text();
    return t ? JSON.parse(t) : [];
  } catch(e) { toast(`Error: ${e.message}`, 'err'); return null; }
}

async function sbInsert(t, d)     { return sb(t, { method:'POST', body:d }); }

async function sbUpdate(t, id, d) {
  const r = await fetch(`${SB_URL}/rest/v1/${t}?id=eq.${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type':'application/json', apikey:SB_KEY, Authorization:`Bearer ${SB_KEY}`, Prefer:'return=minimal' },
    body: JSON.stringify(d)
  });
  if (!r.ok) { toast(`Error al actualizar`, 'err'); return null; }
  return true;
}

async function sbDelete(t, id) {
  const r = await fetch(`${SB_URL}/rest/v1/${t}?id=eq.${id}`, {
    method: 'DELETE',
    headers: { apikey:SB_KEY, Authorization:`Bearer ${SB_KEY}` }
  });
  if (!r.ok) { toast(`Error al eliminar`, 'err'); return null; }
  return true;
}

// ══════════════════════════════════════════════
//  AUTH — Sistema de login con permisos
//
//  Tabla: admins
//  Columnas:
//    id            serial primary key
//    username      text unique not null
//    password      text not null          ← hash SHA-256 en hex
//    role          text default 'admin'   ← 'superadmin' | 'admin'
//    can_add_admins    boolean default false
//    can_delete_admins boolean default false
//    created_at    timestamptz default now()
//
//  Reglas:
//  · Solo superadmin puede crear/eliminar admins y otorgar permisos
//  · Un admin regular puede hacerlo SOLO si tiene can_add_admins /
//    can_delete_admins activado por el superadmin
//  · El superadmin nunca puede ser eliminado ni degradado
//  · Las políticas RLS en Supabase refuerzan todo en el servidor
// ══════════════════════════════════════════════

let currentAdmin = null;

// ── Utilidad: hash SHA-256 ─────────────────────
async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256',
    new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, '0')).join('');
}

// ── Helpers de permisos ───────────────────────
function isSuperAdmin(admin = currentAdmin) {
  return admin && admin.role === 'superadmin';
}
function canAddAdmins(admin = currentAdmin) {
  return isSuperAdmin(admin) || (admin && admin.can_add_admins === true);
}
function canDeleteAdmins(admin = currentAdmin) {
  return isSuperAdmin(admin) || (admin && admin.can_delete_admins === true);
}
function canManagePermissions(admin = currentAdmin) {
  return isSuperAdmin(admin); // solo superadmin
}

// ── API Supabase: admins ───────────────────────

async function authLogin(username, password) {
  const hash = await sha256(password);
  const url  = `${SB_URL}/rest/v1/admins?select=*&username=eq.${encodeURIComponent(username)}`;
  let r;
  try {
    r = await fetch(url, { headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}` } });
  } catch { return { ok: false, msg: 'Sin conexión a la base de datos.' }; }

  if (!r.ok) return { ok: false, msg: 'Error de conexión.' };
  const rows = await r.json();
  if (!rows || rows.length === 0) return { ok: false, msg: 'Usuario no encontrado.' };
  const admin = rows[0];
  if (admin.password !== hash) return { ok: false, msg: 'Contraseña incorrecta.' };

  // Actualizar last_seen_at
  fetch(`${SB_URL}/rest/v1/admins?id=eq.${admin.id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal' },
    body: JSON.stringify({ last_seen_at: new Date().toISOString() })
  }).catch(() => {});

  return { ok: true, admin };
}

async function authAddAdmin(username, password) {
  if (!canAddAdmins()) return { ok: false, msg: 'No tienes permiso para agregar administradores.' };
  const hash = await sha256(password);
  const r = await fetch(`${SB_URL}/rest/v1/admins`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`,
      Prefer: 'return=representation'
    },
    body: JSON.stringify({ username, password: hash, role: 'admin',
                           can_add_admins: false, can_delete_admins: false })
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    const msg = (e.message||'').includes('unique') ? 'Ese nombre de usuario ya existe.' : (e.message || 'No se pudo crear el admin.');
    return { ok: false, msg };
  }
  return { ok: true };
}

async function authDeleteAdmin(id) {
  if (!canDeleteAdmins()) return { ok: false, msg: 'No tienes permiso para eliminar administradores.' };
  const r = await fetch(`${SB_URL}/rest/v1/admins?id=eq.${id}`, {
    method: 'DELETE',
    headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}` }
  });
  if (!r.ok) return { ok: false, msg: 'Error al eliminar.' };
  return { ok: true };
}

async function authListAdmins() {
  const r = await fetch(
    `${SB_URL}/rest/v1/admins?select=id,username,role,can_add_admins,can_delete_admins,avatar_url,last_seen_at,logged_out_at,created_at&order=created_at.asc`,
    { headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}` } }
  );
  if (!r.ok) return [];
  return r.json();
}

async function authUpdatePermissions(id, perms) {
  if (!canManagePermissions()) return { ok: false, msg: 'Solo el superadmin puede cambiar permisos.' };
  const r = await fetch(`${SB_URL}/rest/v1/admins?id=eq.${id}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal'
    },
    body: JSON.stringify(perms)
  });
  if (!r.ok) return { ok: false, msg: 'Error al actualizar permisos.' };
  return { ok: true };
}

// ── Avatar / Foto de perfil ────────────────────
// Usa Supabase Storage (bucket: "avatars", público)
// La columna avatar_url en admins guarda la URL pública

const AVATAR_BUCKET = 'avatars';
let _pendingAvatarBlob = null;   // archivo pendiente de guardar

// Sube la imagen al bucket y devuelve la URL pública
async function uploadAvatarToStorage(adminId, blob) {
  const ext  = blob.type === 'image/png' ? 'png' : blob.type === 'image/webp' ? 'webp' : 'jpg';
  const path = `admin_${adminId}_${Date.now()}.${ext}`;

  const r = await fetch(
    `${SB_URL}/storage/v1/object/${AVATAR_BUCKET}/${path}`,
    {
      method: 'POST',
      headers: {
        'apikey': SB_KEY,
        'Authorization': `Bearer ${SB_KEY}`,
        'Content-Type': blob.type,
        'Cache-Control': '3600',
        'x-upsert': 'true'
      },
      body: blob
    }
  );
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    return { ok: false, msg: e.error || e.message || 'Error al subir imagen.' };
  }
  const publicUrl = `${SB_URL}/storage/v1/object/public/${AVATAR_BUCKET}/${path}`;
  return { ok: true, url: publicUrl };
}

// Actualiza avatar_url en la tabla admins
async function updateAdminAvatarUrl(adminId, url) {
  const r = await fetch(`${SB_URL}/rest/v1/admins?id=eq.${adminId}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal'
    },
    body: JSON.stringify({ avatar_url: url })
  });
  return r.ok;
}

// Renderiza un avatar (img o iniciales) en un elemento contenedor
function renderAvatar(el, avatarUrl, username, size = 32) {
  if (!el) return;
  if (avatarUrl) {
    el.innerHTML = '';
    el.style.background = 'transparent';
    el.style.padding = '0';
    const img = document.createElement('img');
    img.src = avatarUrl;
    img.alt = username;
    img.style.cssText = `width:${size}px;height:${size}px;border-radius:50%;object-fit:cover;display:block;`;
    img.onerror = () => { el.innerHTML = initials(username); el.style.background = 'var(--pink)'; };
    el.appendChild(img);
  } else {
    el.innerHTML = initials(username);
    el.style.background = 'var(--pink)';
  }
}

function initials(name) {
  return (name || '?').substring(0, 2).toUpperCase();
}

// ── Modal de perfil propio ─────────────────────

function openProfileModal() {
  if (!currentAdmin) return;
  _pendingAvatarBlob = null;
  document.getElementById('btnSaveAvatar').disabled = true;
  document.getElementById('btnSaveAvatar').style.opacity = '.5';
  document.getElementById('profileUploadStatus').style.display = 'none';
  document.getElementById('profileModalName').textContent = currentAdmin.username;
  document.getElementById('profileModalRole').textContent = isSuperAdmin() ? 'Superadmin' : 'Administrador';
  // Mostrar avatar actual
  const prev = document.getElementById('profileAvatarPreview');
  prev.style.cssText = 'width:88px;height:88px;border-radius:50%;background:var(--pink);display:flex;align-items:center;justify-content:center;font-size:1.8rem;font-weight:700;color:#fff;overflow:hidden;border:3px solid rgba(233,30,140,.4);box-shadow:0 8px 24px rgba(233,30,140,.3);margin:0 auto;';
  renderAvatar(prev, currentAdmin.avatar_url, currentAdmin.username, 88);
  document.getElementById('mProfile').classList.add('open');
}

function closeProfileModal() {
  document.getElementById('mProfile').classList.remove('open');
  document.getElementById('avatarFileInput').value = '';
  _pendingAvatarBlob = null;
}

function handleAvatarFile(e) {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    showUploadStatus('El archivo supera los 2 MB. Elige una imagen más pequeña.', 'err');
    return;
  }
  if (!['image/jpeg','image/png','image/webp'].includes(file.type)) {
    showUploadStatus('Formato no válido. Usa JPG, PNG o WEBP.', 'err');
    return;
  }
  _pendingAvatarBlob = file;
  // Preview inmediato
  const reader = new FileReader();
  reader.onload = ev => {
    const prev = document.getElementById('profileAvatarPreview');
    prev.innerHTML = '';
    prev.style.background = 'transparent';
    const img = document.createElement('img');
    img.src = ev.target.result;
    img.style.cssText = 'width:88px;height:88px;border-radius:50%;object-fit:cover;display:block;';
    prev.appendChild(img);
  };
  reader.readAsDataURL(file);
  showUploadStatus('Imagen lista. Presiona "Guardar foto" para confirmar.', 'ok');
  document.getElementById('btnSaveAvatar').disabled = false;
  document.getElementById('btnSaveAvatar').style.opacity = '1';
}

function showUploadStatus(msg, type) {
  const el = document.getElementById('profileUploadStatus');
  el.style.display = 'block';
  el.style.color = type === 'err' ? 'var(--red)' : 'var(--green)';
  el.textContent = msg;
}

async function saveAvatar() {
  if (!_pendingAvatarBlob || !currentAdmin) return;
  const btn = document.getElementById('btnSaveAvatar');
  btn.disabled = true;
  btn.textContent = 'Subiendo…';
  showUploadStatus('Subiendo imagen…', '');

  const result = await uploadAvatarToStorage(currentAdmin.id, _pendingAvatarBlob);
  if (!result.ok) {
    showUploadStatus(result.msg, 'err');
    btn.disabled = false;
    btn.textContent = 'Guardar foto';
    return;
  }

  const saved = await updateAdminAvatarUrl(currentAdmin.id, result.url);
  btn.textContent = 'Guardar foto';
  if (!saved) {
    showUploadStatus('Imagen subida pero no se pudo guardar la URL. Intenta de nuevo.', 'err');
    btn.disabled = false;
    return;
  }

  // Actualizar estado local y UI
  currentAdmin.avatar_url = result.url;
  sessionStorage.setItem('mpd_admin', JSON.stringify(currentAdmin));
  updateTopbarAvatar();
  toast('Foto de perfil actualizada ✓', 'ok');
  showUploadStatus('¡Guardado correctamente!', 'ok');
  btn.disabled = true;
  btn.style.opacity = '.5';
  _pendingAvatarBlob = null;
}

// Actualiza el avatar en el topbar
function updateTopbarAvatar() {
  const el = document.getElementById('topbarAvatar');
  if (!el || !currentAdmin) return;
  el.style.cssText = 'width:32px;height:32px;border-radius:50%;background:var(--pink);color:#fff;display:flex;align-items:center;justify-content:center;font-size:0.7rem;font-weight:700;overflow:hidden;';
  renderAvatar(el, currentAdmin.avatar_url, currentAdmin.username, 32);
}

function showLogin() {
  document.getElementById('loginScreen').style.display = 'flex';
  document.getElementById('appRoot').style.display     = 'none';
  document.getElementById('loginErr').textContent      = '';
  document.getElementById('loginUser').value           = '';
  document.getElementById('loginPass').value           = '';
}

function showApp() {
  document.getElementById('loginScreen').style.display = 'none';
  document.getElementById('appRoot').style.display     = 'flex';
  if (currentAdmin) {
    document.querySelector('.user-name').textContent = currentAdmin.username;
    document.querySelector('.user-role').textContent =
      isSuperAdmin() ? 'Superadmin' : 'Administrador';
    updateTopbarAvatar();
    const btnPanel = document.getElementById('btnAdminPanel');
    if (btnPanel) btnPanel.style.display = (canAddAdmins() || canDeleteAdmins() || isSuperAdmin()) ? '' : 'none';
  }
}

async function handleLogin() {
  const username = document.getElementById('loginUser').value.trim();
  const password = document.getElementById('loginPass').value;
  const errEl    = document.getElementById('loginErr');
  const btn      = document.getElementById('loginBtn');

  if (!username || !password) { errEl.textContent = 'Completa todos los campos.'; return; }

  btn.disabled    = true;
  btn.textContent = 'Verificando…';
  errEl.textContent = '';

  const result = await authLogin(username, password);

  btn.disabled    = false;
  btn.textContent = 'Ingresar';

  if (!result.ok) { errEl.textContent = result.msg; return; }

  currentAdmin = result.admin;
  sessionStorage.setItem('mpd_admin', JSON.stringify(currentAdmin));
  showApp();
  startHeartbeat();
  updateConnBadge(true);
  loadAll();
  initNav();
  initPuestoChips();
}

async function handleLogout() {
  clearInterval(window._heartbeat);
  window._loggingOut = true;
  if (currentAdmin) {
    const now        = new Date().toISOString();
    const offlineTime = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    try {
      await fetch(`${SB_URL}/rest/v1/admins?id=eq.${currentAdmin.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal' },
        body: JSON.stringify({ last_seen_at: offlineTime, logged_out_at: now })
      });
    } catch(_) {}
  }
  currentAdmin = null;
  sessionStorage.removeItem('mpd_admin');
  window._loggingOut = false;
  showLogin();
}

function startHeartbeat() {
  clearInterval(window._heartbeat);
  window._heartbeat = setInterval(() => {
    if (!currentAdmin) return;
    fetch(`${SB_URL}/rest/v1/admins?id=eq.${currentAdmin.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal' },
      body: JSON.stringify({ last_seen_at: new Date().toISOString() })
    }).catch(() => {});
  }, 2 * 60 * 1000); // cada 2 minutos
}

function clearPresence() {
  if (!currentAdmin) return;
  const now        = new Date().toISOString();
  const offlineTime = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const body = JSON.stringify({ last_seen_at: offlineTime, logged_out_at: now });
  const blob = new Blob([body], { type: 'application/json' });
  navigator.sendBeacon(`${SB_URL}/rest/v1/admins?id=eq.${currentAdmin.id}`, blob);
  fetch(`${SB_URL}/rest/v1/admins?id=eq.${currentAdmin.id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal' },
    body, keepalive: true
  }).catch(() => {});
}

// Limpiar presencia al cerrar pestaña
window.addEventListener('beforeunload', clearPresence);

// Solo actualizar al volver visible — no al ocultarse
document.addEventListener('visibilitychange', () => {
  if (!currentAdmin || window._loggingOut) return;
  if (document.visibilityState === 'visible') {
    fetch(`${SB_URL}/rest/v1/admins?id=eq.${currentAdmin.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, Prefer: 'return=minimal' },
      body: JSON.stringify({ last_seen_at: new Date().toISOString() })
    }).catch(() => {});
  }
});

// ── Panel de Admins ────────────────────────────

async function openAdminPanel() {
  // Verificar que el usuario tiene al menos algún permiso de gestión
  if (!canAddAdmins() && !canDeleteAdmins() && !isSuperAdmin()) {
    toast('No tienes permiso para gestionar administradores.', 'err');
    return;
  }
  document.getElementById('mAdmin').classList.add('open');
  // Mostrar/ocultar sección de agregar según permiso
  document.getElementById('addAdminSection').style.display = canAddAdmins() ? '' : 'none';
  await renderAdminList();
}

function closeAdminPanel() {
  document.getElementById('mAdmin').classList.remove('open');
  document.getElementById('newAdminUser').value = '';
  document.getElementById('newAdminPass').value = '';
  document.getElementById('adminFormErr').textContent = '';
}

async function renderAdminList() {
  const list  = await authListAdmins();
  const tbody = document.getElementById('adminListBody');
  tbody.innerHTML = '';

  // Actualizar contador en encabezado
  const onlineCount = list.filter(a => isOnline(a.last_seen_at)).length;
  const headerEl = document.getElementById('adminOnlineCount');
  if (headerEl) {
    headerEl.textContent = `${onlineCount} en línea ahora`;
    headerEl.style.color = onlineCount > 0 ? 'var(--green)' : 'var(--text-dim)';
  }

  list.forEach(a => {
    const isSelf      = currentAdmin && currentAdmin.id === a.id;
    const isSuper     = a.role === 'superadmin';
    const canDelete   = canDeleteAdmins() && !isSuper && !isSelf;
    const canEditPerm = canManagePermissions() && !isSuper && !isSelf;
    const online      = isOnline(a.last_seen_at);
    const lastSeen    = fmtLastSeen(a);

    const roleBadge = isSuper
      ? `<span style="background:rgba(233,30,140,.15);color:var(--pink);border:1px solid rgba(233,30,140,.3);border-radius:4px;padding:2px 7px;font-size:.68rem;font-weight:700">Superadmin</span>`
      : `<span style="background:var(--surface2);color:var(--text-muted);border:1px solid var(--border);border-radius:4px;padding:2px 7px;font-size:.68rem;">Admin</span>`;

    const permBadges = !isSuper ? `
      <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
        ${permChip(a.id, 'can_add_admins',    a.can_add_admins,    '+ Crear admins', canEditPerm)}
        ${permChip(a.id, 'can_delete_admins', a.can_delete_admins, '✕ Eliminar admins', canEditPerm)}
      </div>` : '';

    const actions = isSelf
      ? `<span style="font-size:.7rem;color:var(--text-dim)">Tu cuenta</span>`
      : isSuper ? `<span style="font-size:.7rem;color:var(--text-dim)">Protegido</span>`
      : canDelete
        ? `<button onclick="deleteAdmin(${a.id},'${escHtml(a.username)}',${a.avatar_url ? `'${a.avatar_url}'` : 'null'})"
             style="background:var(--red-dim);border:1px solid var(--red);color:var(--red);border-radius:5px;padding:3px 10px;font-size:.73rem;cursor:pointer;font-family:Inter,sans-serif">
             Eliminar</button>`
        : `<span style="font-size:.7rem;color:var(--text-dim)">Sin permiso</span>`;

    const tr = document.createElement('tr');
    tr.style.borderBottom = '1px solid var(--border)';

    // Celda de usuario con avatar + indicador online
    const tdUser = document.createElement('td');
    tdUser.style.cssText = 'padding:10px 12px;vertical-align:middle';
    tdUser.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;">
        <div style="position:relative;flex-shrink:0;">
          <div class="admin-avatar-cell" id="avaCell_${a.id}" style="width:36px;height:36px;border-radius:50%;background:var(--pink);display:flex;align-items:center;justify-content:center;font-size:.72rem;font-weight:700;color:#fff;overflow:hidden;border:2px solid ${online ? 'rgba(34,197,94,.5)' : 'rgba(233,30,140,.25)'};"></div>
          <span style="position:absolute;bottom:0;right:0;width:10px;height:10px;border-radius:50%;background:${online ? 'var(--green)' : 'var(--surface3)'};border:2px solid var(--surface);display:block;" title="${online ? 'En línea' : lastSeen}"></span>
        </div>
        <div>
          <div style="font-size:.82rem;color:var(--text);font-weight:500">${escHtml(a.username)}${isSelf?' <span style="font-size:.65rem;color:var(--text-dim)">(tú)</span>':''}</div>
          <div style="font-size:.7rem;color:${online ? 'var(--green)' : 'var(--text-muted)'};margin-top:1px;">${online ? '● En línea' : lastSeen}</div>
        </div>
      </div>`;

    const tdRole = document.createElement('td');
    tdRole.style.cssText = 'padding:10px 12px;vertical-align:middle';
    tdRole.innerHTML = `${roleBadge}${permBadges}`;

    const tdActions = document.createElement('td');
    tdActions.style.cssText = 'padding:10px 12px;text-align:right;vertical-align:middle';
    tdActions.innerHTML = actions;

    tr.appendChild(tdUser);
    tr.appendChild(tdRole);
    tr.appendChild(tdActions);
    tbody.appendChild(tr);

    // Renderizar avatar real después de insertar en DOM
    const avaEl = document.getElementById(`avaCell_${a.id}`);
    renderAvatar(avaEl, a.avatar_url, a.username, 36);
  });
}

function permChip(adminId, field, active, label, editable) {
  const activeStyle = active
    ? 'background:rgba(34,197,94,.15);color:var(--green);border-color:rgba(34,197,94,.3);'
    : 'background:var(--surface3);color:var(--text-dim);border-color:var(--border);';
  const cursor = editable ? 'cursor:pointer;' : 'cursor:default;opacity:.5;';
  const onclick = editable ? `onclick="togglePerm(${adminId},'${field}',${!active})"` : '';
  return `<span ${onclick} style="display:inline-flex;align-items:center;gap:4px;border:1px solid;border-radius:4px;padding:2px 7px;font-size:.68rem;font-weight:600;${activeStyle}${cursor}transition:all .2s" title="${editable?'Clic para cambiar':'Sin permiso para editar'}">
    ${active ? '✓' : '○'} ${label}</span>`;
}

function escHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function isOnline(lastSeen) {
  if (!lastSeen) return false;
  return (Date.now() - new Date(lastSeen).getTime()) < 3 * 60 * 1000;
}

function fmtLastSeen(admin) {
  const ts = admin.logged_out_at || admin.last_seen_at;
  if (!ts) return 'Nunca conectado';
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
  if (diff < 10)  return 'Hace unos segundos';
  if (diff < 60)  return `Hace ${diff} seg`;
  const mins = Math.floor(diff / 60);
  if (mins < 60)  return `Hace ${mins} ${mins === 1 ? 'minuto' : 'minutos'}`;
  const hrs  = Math.floor(diff / 3600);
  if (hrs  < 24)  return `Hace ${hrs} ${hrs === 1 ? 'hora' : 'horas'}`;
  const days = Math.floor(diff / 86400);
  return `Hace ${days} ${days === 1 ? 'día' : 'días'}`;
}

async function togglePerm(id, field, value) {
  if (!canManagePermissions()) { toast('Solo el superadmin puede cambiar permisos.', 'err'); return; }
  const result = await authUpdatePermissions(id, { [field]: value });
  if (!result.ok) { toast(result.msg, 'err'); return; }
  toast(`Permiso actualizado`, 'ok');
  await renderAdminList();
}

async function saveNewAdmin() {
  if (!canAddAdmins()) { toast('No tienes permiso para agregar administradores.', 'err'); return; }
  const username = document.getElementById('newAdminUser').value.trim();
  const password = document.getElementById('newAdminPass').value;
  const errEl    = document.getElementById('adminFormErr');
  if (!username || !password) { errEl.textContent = 'Completa usuario y contraseña.'; return; }
  if (password.length < 6)   { errEl.textContent = 'La contraseña debe tener al menos 6 caracteres.'; return; }
  const result = await authAddAdmin(username, password);
  if (!result.ok) { errEl.textContent = result.msg; return; }
  errEl.textContent = '';
  document.getElementById('newAdminUser').value = '';
  document.getElementById('newAdminPass').value = '';
  toast('Administrador creado correctamente', 'ok');
  await renderAdminList();
}

async function deleteAdmin(id, username, avatarUrl) {
  confirmDelAdmin(id, username, avatarUrl);
}

// ── Sidebar helpers ────────────────────────────
function openSidebar()   { document.querySelector('.sidebar').classList.add('open'); document.getElementById('sidebarOverlay').classList.add('active'); }
function closeSidebar()  { document.querySelector('.sidebar').classList.remove('open'); document.getElementById('sidebarOverlay').classList.remove('active'); }
function toggleSidebar() { document.querySelector('.sidebar').classList.contains('open') ? closeSidebar() : openSidebar(); }

// ── Init ───────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  document.getElementById('loginPass').addEventListener('keydown', e => { if (e.key === 'Enter') handleLogin(); });
  document.getElementById('loginUser').addEventListener('keydown', e => { if (e.key === 'Enter') handleLogin(); });
  document.getElementById('menuToggle').addEventListener('click', toggleSidebar);

  // Re-render cards/tabla cuando cambia el tamaño de ventana
  let _resizeTimer;
  window.addEventListener('resize', () => {
    clearTimeout(_resizeTimer);
    _resizeTimer = setTimeout(() => {
      if (arrData.length) renderArrendatarios(arrData);
      if (pstData.length) renderPuestos(pstData);
      if (prdData.length) renderProductos(prdData);
      if (pagData.length) renderPagos(pagData);
      if (secData.length) renderSectores(secData);
    }, 150);
  });

  const saved = sessionStorage.getItem('mpd_admin');
  if (saved) {
    try {
      currentAdmin = JSON.parse(saved);
      showApp();
      startHeartbeat();
      updateConnBadge(true);
      loadAll();
      initNav();
      initPuestoChips();
      return;
    } catch(e) { sessionStorage.removeItem('mpd_admin'); }
  }
  showLogin();
});

function updateConnBadge(ok = true) {
  const dot   = document.getElementById('connDot');
  const label = document.getElementById('connLabel');
  if (ok) { dot.className = 'conn-dot ok'; label.textContent = 'Conectado'; }
  else    { dot.className = 'conn-dot err'; label.textContent = 'Sin conexión'; }
}

async function loadAll() {
  await Promise.all([
    loadArrendatarios(),
    loadPuestos(),
    loadProductos(),
    loadPagos(),
    loadSectores()
  ]);
  renderDash();
}

// ── Navigation ─────────────────────────────────
const pageTitles = {
  dashboard:      'Analytics',
  arrendatarios:  'Arrendatarios',
  puestos:        'Puestos Comerciales',
  productos:      'Productos',
  pagos:          'Registro de Pagos',
  sectores:       'Sectores del Mercado'
};

function initNav() {
  document.querySelectorAll('.nav-btn[data-section]').forEach(btn => {
    btn.addEventListener('click', () => {
      const sec = btn.dataset.section;
      document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`page-${sec}`).classList.add('active');
      document.getElementById('pageTitle').textContent = pageTitles[sec] || sec;
      closeSidebar();
    });
  });
}

function goSection(sec) {
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelector(`.nav-btn[data-section="${sec}"]`).classList.add('active');
  document.getElementById(`page-${sec}`).classList.add('active');
  document.getElementById('pageTitle').textContent = pageTitles[sec];
}

// ── Global search ──────────────────────────────
function onGlobalSearch() {
  const q = document.getElementById('globalSearch').value.toLowerCase();
  if (!q) return;
  const act = document.querySelector('.page.active');
  if (!act) return;
  const inp = act.querySelector('.table-search');
  if (inp) { inp.value = q; inp.dispatchEvent(new Event('input')); }
}

// ── Toast ──────────────────────────────────────
function toast(msg, type = '') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = `toast ${type} show`;
  setTimeout(() => t.classList.remove('show'), 3200);
}

// ── Modals ─────────────────────────────────────
function openForm(type) {
  if (type === 'arrendatario') openArrForm();
  else if (type === 'puesto')   openPuestoForm();
  else if (type === 'producto') openProdForm();
  else if (type === 'pago')     openPagoForm();
  else if (type === 'sector')   openSectorForm();
}
function closeModal(id) { document.getElementById(id).classList.remove('open'); }
document.addEventListener('click', e => {
  if (e.target.classList.contains('modal-bg')) e.target.classList.remove('open');
});

// ═══════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════
function renderDash() {
  const activos  = arrData.filter(a => a.estado === 'activo').length;
  const arrEnd   = pstData.filter(p => p.estado === 'arrendado').length;
  const dispon   = pstData.filter(p => p.estado === 'disponible').length;
  const manten   = pstData.filter(p => p.estado === 'mantenimiento').length;
  const prodAct  = prdData.filter(p => p.estado === 'activo').length;
  const pagPend  = pagData.filter(p => p.estado === 'pendiente').length;
  const totalRec = pagData.filter(p => p.estado === 'pagado').reduce((s,p) => s + (p.monto||0), 0);

  document.getElementById('stArrendatarios').textContent        = arrData.length;
  document.getElementById('stArrendatariosActivos').textContent = activos + ' activos';
  document.getElementById('stPuestos').textContent              = pstData.length;
  document.getElementById('stPuestosArr').textContent           = arrEnd + ' puestos';
  document.getElementById('stDisponibles').textContent          = dispon;
  document.getElementById('stMantenimiento').textContent        = manten + ' puestos';
  document.getElementById('stProductos').textContent            = prdData.length;
  document.getElementById('stProductosActivos').textContent     = prodAct + ' activos';
  document.getElementById('stPagos').textContent                = `B/. ${totalRec.toFixed(2)}`;
  document.getElementById('stPagosPend').textContent            = pagPend + ' pendientes';
  document.getElementById('stSectores').textContent             = secData.length;
  document.getElementById('stSectoresAct').textContent          = secData.filter(s=>s.activo).length + ' activos';

  miniList('miniArrendatarios', arrData.slice(0,6).map(a => ({
    icon: (a.nombre[0]||'?')+(a.apellido[0]||''),
    name: `${a.nombre} ${a.apellido}`,
    sub:  a.cedula,
    badge: a.estado,
  })));
  miniList('miniPuestos', pstData.slice(0,6).map(p => ({
    icon: p.numero_puesto.slice(0,3),
    name: p.nombre_local,
    sub:  p.sector || 'Sin sector',
    badge: p.estado,
  })));
  miniList('miniProductos', prdData.slice(0,6).map(p => ({
    icon: (p.nombre[0]||'P'),
    name: p.nombre,
    sub:  p.categoria || 'Sin categoría',
    badge: p.estado,
  })));
}

function miniList(id, rows) {
  const el = document.getElementById(id);
  if (!rows.length) { el.innerHTML = '<p style="padding:14px 18px;font-size:.78rem;color:var(--text-muted)">Sin registros</p>'; return; }
  el.innerHTML = rows.map(r => `
    <div class="mini-row">
      <div class="mini-avatar">${r.icon}</div>
      <div class="mini-info">
        <div class="mini-name">${r.name}</div>
        <div class="mini-sub">${r.sub}</div>
      </div>
      <span class="badge badge-${r.badge}">${r.badge}</span>
    </div>
  `).join('');
}

// ── Responsive helper ──────────────────────────
function isMobile() { return window.innerWidth <= 640; }

// ═══════════════════════════════════════════════
// ARRENDATARIOS
// ═══════════════════════════════════════════════
async function loadArrendatarios() {
  const d = await sb('arrendatarios', { order: 'apellido.asc' });
  if (!d) return;
  arrData = d;
  renderArrendatarios(d);
}

function renderArrendatarios(list) {
  const tb = document.getElementById('tbArrendatarios');
  const em = document.getElementById('emptyArr');
  if (!list.length) { tb.innerHTML = ''; em.style.display = 'block'; return; }
  em.style.display = 'none';

  if (isMobile()) {
    // Cerrar la tabla y renderizar cards fuera
    tb.innerHTML = '';
    const container = tb.closest('.table-card');
    let cardWrap = container.querySelector('.mobile-cards');
    if (!cardWrap) {
      cardWrap = document.createElement('div');
      cardWrap.className = 'mobile-cards';
      container.appendChild(cardWrap);
    }
    cardWrap.innerHTML = list.map(a => `
      <div class="m-card">
        <div class="m-card-top">
          <div>
            <div class="m-card-title">${a.nombre} ${a.apellido}</div>
            <div class="m-card-sub">${a.cedula}</div>
          </div>
          <span class="badge badge-${a.estado}">${a.estado}</span>
        </div>
        <div class="m-card-rows">
          ${a.telefono ? `<div class="m-card-row"><span>Teléfono</span><span>${a.telefono}</span></div>` : ''}
          ${a.email    ? `<div class="m-card-row"><span>Email</span><span>${a.email}</span></div>` : ''}
          <div class="m-card-row"><span>Registro</span><span>${fmtDate(a.fecha_registro)}</span></div>
        </div>
        <div class="m-card-actions">
          <button class="btn-edit" onclick="editArr('${a.id}')">Editar</button>
          <button class="btn-del"  onclick="confirmDel('arrendatarios','${a.id}','${a.nombre} ${a.apellido}')">Eliminar</button>
        </div>
      </div>`).join('');
    return;
  }

  // Limpiar cards si existían
  const old = tb.closest('.table-card').querySelector('.mobile-cards');
  if (old) old.innerHTML = '';

  tb.innerHTML = list.map(a => `
    <tr>
      <td><span style="font-weight:600;color:var(--pink)">${a.cedula}</span></td>
      <td>${a.nombre} ${a.apellido}</td>
      <td>${a.telefono||'–'}</td>
      <td>${a.email||'–'}</td>
      <td><span class="badge badge-${a.estado}">${a.estado}</span></td>
      <td style="color:var(--text-muted);font-size:.75rem">${fmtDate(a.fecha_registro)}</td>
      <td><div class="act-wrap">
        <button class="btn-edit" onclick="editArr('${a.id}')">Editar</button>
        <button class="btn-del"  onclick="confirmDel('arrendatarios','${a.id}','${a.nombre} ${a.apellido}')">Eliminar</button>
      </div></td>
    </tr>
  `).join('');
}

function filterTable(type) {
  const inp = document.querySelector(`#page-${type} .table-search`);
  const q = inp ? inp.value.toLowerCase() : '';
  if (type === 'arrendatarios') {
    renderArrendatarios(arrData.filter(a => `${a.nombre} ${a.apellido} ${a.cedula}`.toLowerCase().includes(q)));
  } else if (type === 'puestos') {
    renderPuestos(pstData.filter(p =>
      `${p.numero_puesto} ${p.nombre_local} ${p.sector||''}`.toLowerCase().includes(q) &&
      (puestoFilter === 'all' || p.estado === puestoFilter)
    ));
  } else if (type === 'productos') {
    renderProductos(prdData.filter(p => `${p.nombre} ${p.categoria||''}`.toLowerCase().includes(q)));
  } else if (type === 'pagos') {
    renderPagos(pagData.filter(p => `${p.concepto||''} ${p.estado}`.toLowerCase().includes(q)));
  } else if (type === 'sectores') {
    renderSectores(secData.filter(s => `${s.nombre} ${s.descripcion||''}`.toLowerCase().includes(q)));
  }
}

function openArrForm(a = null) {
  document.getElementById('aId').value       = a ? a.id : '';
  document.getElementById('aCedula').value   = a ? a.cedula : '';
  document.getElementById('aNombre').value   = a ? a.nombre : '';
  document.getElementById('aApellido').value = a ? a.apellido : '';
  document.getElementById('aTel').value      = a ? (a.telefono||'') : '';
  document.getElementById('aEmail').value    = a ? (a.email||'') : '';
  document.getElementById('aDirec').value    = a ? (a.direccion||'') : '';
  document.getElementById('aEstado').value   = a ? a.estado : 'activo';
  document.getElementById('errArr').textContent = '';
  document.getElementById('mArrTitle').textContent = a ? 'Editar Arrendatario' : 'Nuevo Arrendatario';
  document.getElementById('mArrendatario').classList.add('open');
}
function editArr(id) { openArrForm(arrData.find(x=>x.id===id)); }

async function saveArrendatario() {
  const id   = document.getElementById('aId').value;
  const ced  = document.getElementById('aCedula').value.trim();
  const nom  = document.getElementById('aNombre').value.trim();
  const ape  = document.getElementById('aApellido').value.trim();
  const err  = document.getElementById('errArr');
  if (!ced||!nom||!ape) { err.textContent='Cédula, nombre y apellido son obligatorios.'; return; }
  err.textContent = '';
  const p = {
    cedula:ced, nombre:nom, apellido:ape,
    telefono: document.getElementById('aTel').value.trim()||null,
    email:    document.getElementById('aEmail').value.trim()||null,
    direccion:document.getElementById('aDirec').value.trim()||null,
    estado:   document.getElementById('aEstado').value,
  };
  let ok;
  if (id) { ok = await sbUpdate('arrendatarios',id,p); if(ok!==null) toast('Arrendatario actualizado','ok'); }
  else    { ok = await sbInsert('arrendatarios',p);    if(ok)        toast('Arrendatario registrado','ok'); }
  if (ok !== null) { closeModal('mArrendatario'); await loadArrendatarios(); renderDash(); populateSelects(); }
}

// ═══════════════════════════════════════════════
// PUESTOS
// ═══════════════════════════════════════════════
async function loadPuestos() {
  const d = await sb('puestos', { select:'*,arrendatarios(nombre,apellido)', order:'numero_puesto.asc' });
  if (!d) return;
  pstData = d;
  renderPuestos(d);
}

function renderPuestos(list) {
  const tb = document.getElementById('tbPuestos');
  const em = document.getElementById('emptyPuestos');
  if (!list.length) { tb.innerHTML=''; em.style.display='block'; return; }
  em.style.display = 'none';

  if (isMobile()) {
    tb.innerHTML = '';
    const container = tb.closest('.table-card');
    let cardWrap = container.querySelector('.mobile-cards');
    if (!cardWrap) { cardWrap = document.createElement('div'); cardWrap.className = 'mobile-cards'; container.appendChild(cardWrap); }
    cardWrap.innerHTML = list.map(p => {
      const arr   = p.arrendatarios ? `${p.arrendatarios.nombre} ${p.arrendatarios.apellido}` : null;
      const renta = p.renta_mensual != null ? `B/. ${Number(p.renta_mensual).toFixed(2)}` : null;

      // Color del badge de estado para el borde lateral de la card
      const borderColor = p.estado === 'arrendado' ? 'var(--blue)' : p.estado === 'disponible' ? 'var(--green)' : 'var(--yellow)';

      return `<div class="m-card" style="border-left: 3px solid ${borderColor};">
        <div class="m-card-top">
          <div style="flex:1;min-width:0;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span style="font-size:1rem;font-weight:800;color:var(--pink)">${p.numero_puesto}</span>
              <span class="badge badge-${p.estado}" style="font-size:.65rem">${lblEstado(p.estado)}</span>
            </div>
            <div class="m-card-title" style="margin-top:3px">${p.nombre_local}</div>
            ${p.sector ? `<div class="m-card-sub">📍 ${p.sector}</div>` : ''}
          </div>
          ${renta ? `<div style="text-align:right;flex-shrink:0;">
            <div style="font-size:.65rem;color:var(--text-muted);margin-bottom:1px;">Renta/mes</div>
            <div style="font-size:.95rem;font-weight:700;color:var(--green)">${renta}</div>
          </div>` : ''}
        </div>
        ${arr || p.area_m2 != null || p.fecha_inicio_contrato ? `
        <div class="m-card-rows" style="margin-top:8px;">
          ${arr ? `<div class="m-card-row"><span>👤 Arrendatario</span><span style="font-weight:500">${arr}</span></div>` : ''}
          ${p.area_m2 != null ? `<div class="m-card-row"><span>📐 Área</span><span>${p.area_m2} m²</span></div>` : ''}
          ${p.fecha_inicio_contrato ? `<div class="m-card-row"><span>📅 Contrato</span><span>${fmtDate(p.fecha_inicio_contrato)}${p.fecha_fin_contrato?' → '+fmtDate(p.fecha_fin_contrato):''}</span></div>` : ''}
        </div>` : ''}
        <div class="m-card-actions">
          <button class="btn-edit" onclick="editPuesto('${p.id}')">✏️ Editar</button>
          <button class="btn-del"  onclick="confirmDel('puestos','${p.id}','Puesto ${p.numero_puesto}')">🗑 Eliminar</button>
        </div>
      </div>`;
    }).join('');
    return;
  }

  const old = tb.closest('.table-card').querySelector('.mobile-cards');
  if (old) old.innerHTML = '';

  tb.innerHTML = list.map(p => {
    const arr   = p.arrendatarios ? `${p.arrendatarios.nombre} ${p.arrendatarios.apellido}` : '–';
    const renta = p.renta_mensual!=null ? `B/. ${Number(p.renta_mensual).toFixed(2)}` : '–';
    return `<tr>
      <td><span style="font-weight:700;color:var(--pink)">${p.numero_puesto}</span></td>
      <td>${p.nombre_local}</td>
      <td>${p.sector||'–'}</td>
      <td>${p.area_m2!=null?p.area_m2:'–'}</td>
      <td><span class="badge badge-${p.estado}">${lblEstado(p.estado)}</span></td>
      <td>${arr}</td>
      <td>${renta}</td>
      <td><div class="act-wrap">
        <button class="btn-edit" onclick="editPuesto('${p.id}')">Editar</button>
        <button class="btn-del"  onclick="confirmDel('puestos','${p.id}','Puesto ${p.numero_puesto}')">Eliminar</button>
      </div></td>
    </tr>`;
  }).join('');
}

function initPuestoChips() {
  document.querySelectorAll('#filterPuestos .chip').forEach(c => {
    c.addEventListener('click', () => {
      document.querySelectorAll('#filterPuestos .chip').forEach(x=>x.classList.remove('active'));
      c.classList.add('active');
      puestoFilter = c.dataset.filter;
      filterTable('puestos');
    });
  });
}

function toggleArrField() {
  const est = document.getElementById('pEst').value;
  document.getElementById('pArrField').style.display = est==='arrendado' ? 'flex' : 'none';
}

function populateSelects() {
  const s1 = document.getElementById('pArr');
  const v1 = s1.value;
  s1.innerHTML = '<option value="">– Sin arrendatario –</option>' +
    arrData.filter(a=>a.estado==='activo').map(a=>`<option value="${a.id}">${a.nombre} ${a.apellido} (${a.cedula})</option>`).join('');
  s1.value = v1;

  const s2 = document.getElementById('prPuesto');
  const v2 = s2.value;
  s2.innerHTML = '<option value="">– Sin puesto –</option>' +
    pstData.map(p=>`<option value="${p.id}">${p.numero_puesto} – ${p.nombre_local}</option>`).join('');
  s2.value = v2;

  // Select arrendatario en pagos
  const s3 = document.getElementById('pagArr');
  if (s3) {
    const v3 = s3.value;
    s3.innerHTML = '<option value="">– Sin arrendatario –</option>' +
      arrData.filter(a=>a.estado==='activo').map(a=>`<option value="${a.id}">${a.nombre} ${a.apellido}</option>`).join('');
    s3.value = v3;
  }

  // Select puesto en pagos
  const s4 = document.getElementById('pagPuesto');
  if (s4) {
    const v4 = s4.value;
    s4.innerHTML = '<option value="">– Sin puesto –</option>' +
      pstData.map(p=>`<option value="${p.id}">${p.numero_puesto} – ${p.nombre_local}</option>`).join('');
    s4.value = v4;
  }
}

function openPuestoForm(p = null) {
  document.getElementById('pId').value    = p ? p.id : '';
  document.getElementById('pNum').value   = p ? p.numero_puesto : '';
  document.getElementById('pNom').value   = p ? p.nombre_local : '';
  document.getElementById('pSec').value   = p ? (p.sector||'') : '';
  document.getElementById('pArea').value  = p ? (p.area_m2||'') : '';
  document.getElementById('pEst').value   = p ? p.estado : 'disponible';
  document.getElementById('pRenta').value = p ? (p.renta_mensual||'') : '';
  document.getElementById('pIni').value   = p ? (p.fecha_inicio_contrato||'') : '';
  document.getElementById('pFin').value   = p ? (p.fecha_fin_contrato||'') : '';
  document.getElementById('errPuesto').textContent = '';
  document.getElementById('mPuestoTitle').textContent = p ? 'Editar Puesto' : 'Nuevo Puesto Comercial';
  populateSelects();
  document.getElementById('pArr').value = p ? (p.arrendatario_id||'') : '';
  toggleArrField();
  document.getElementById('mPuesto').classList.add('open');
}
function editPuesto(id) { openPuestoForm(pstData.find(x=>x.id===id)); }

async function savePuesto() {
  const id  = document.getElementById('pId').value;
  const num = document.getElementById('pNum').value.trim();
  const nom = document.getElementById('pNom').value.trim();
  const err = document.getElementById('errPuesto');
  if (!num||!nom) { err.textContent='Número de puesto y nombre son obligatorios.'; return; }
  err.textContent = '';
  const p = {
    numero_puesto: num, nombre_local: nom,
    sector:        document.getElementById('pSec').value.trim()||null,
    area_m2:       document.getElementById('pArea').value ? parseFloat(document.getElementById('pArea').value) : null,
    estado:        document.getElementById('pEst').value,
    renta_mensual: document.getElementById('pRenta').value ? parseFloat(document.getElementById('pRenta').value) : null,
    arrendatario_id:       document.getElementById('pArr').value||null,
    fecha_inicio_contrato: document.getElementById('pIni').value||null,
    fecha_fin_contrato:    document.getElementById('pFin').value||null,
  };
  let ok;
  if (id) { ok = await sbUpdate('puestos',id,p); if(ok!==null) toast('Puesto actualizado','ok'); }
  else    { ok = await sbInsert('puestos',p);    if(ok)        toast('Puesto registrado','ok'); }
  if (ok !== null) { closeModal('mPuesto'); await loadPuestos(); renderDash(); populateSelects(); }
}

// ═══════════════════════════════════════════════
// PRODUCTOS
// ═══════════════════════════════════════════════
async function loadProductos() {
  const d = await sb('productos', { select:'*,puestos(numero_puesto,nombre_local)', order:'nombre.asc' });
  if (!d) return;
  prdData = d;
  renderProductos(d);
}

function renderProductos(list) {
  const tb = document.getElementById('tbProductos');
  const em = document.getElementById('emptyProd');
  if (!list.length) { tb.innerHTML=''; em.style.display='block'; return; }
  em.style.display = 'none';

  if (isMobile()) {
    tb.innerHTML = '';
    const container = tb.closest('.table-card');
    let cardWrap = container.querySelector('.mobile-cards');
    if (!cardWrap) { cardWrap = document.createElement('div'); cardWrap.className = 'mobile-cards'; container.appendChild(cardWrap); }
    cardWrap.innerHTML = list.map(p => {
      const puesto = p.puestos ? `${p.puestos.numero_puesto} – ${p.puestos.nombre_local}` : null;
      const precio = p.precio!=null ? `B/. ${Number(p.precio).toFixed(2)}` : null;
      return `<div class="m-card">
        <div class="m-card-top">
          <div>
            <div class="m-card-title">${p.nombre}</div>
            <div class="m-card-sub">${p.categoria||'Sin categoría'}</div>
          </div>
          <span class="badge badge-${p.estado}">${p.estado}</span>
        </div>
        <div class="m-card-rows">
          ${precio  ? `<div class="m-card-row"><span>Precio</span><span style="color:var(--pink);font-weight:700">${precio} / ${p.unidad_medida||'unidad'}</span></div>` : ''}
          ${puesto  ? `<div class="m-card-row"><span>Puesto</span><span>${puesto}</span></div>` : ''}
          ${p.descripcion ? `<div class="m-card-row"><span>Descripción</span><span>${p.descripcion}</span></div>` : ''}
        </div>
        <div class="m-card-actions">
          <button class="btn-edit" onclick="editProd('${p.id}')">Editar</button>
          <button class="btn-del"  onclick="confirmDel('productos','${p.id}','${p.nombre}')">Eliminar</button>
        </div>
      </div>`;
    }).join('');
    return;
  }

  const old = tb.closest('.table-card').querySelector('.mobile-cards');
  if (old) old.innerHTML = '';

  tb.innerHTML = list.map(p => {
    const puesto = p.puestos ? `${p.puestos.numero_puesto} – ${p.puestos.nombre_local}` : '–';
    const precio = p.precio!=null ? `B/. ${Number(p.precio).toFixed(2)}` : '–';
    return `<tr>
      <td>
        <div style="font-weight:600">${p.nombre}</div>
        ${p.descripcion?`<div style="font-size:.7rem;color:var(--text-muted)">${p.descripcion}</div>`:''}
      </td>
      <td>${p.categoria||'–'}</td>
      <td style="font-weight:600;color:var(--pink)">${precio}</td>
      <td>${p.unidad_medida||'unidad'}</td>
      <td style="font-size:.75rem">${puesto}</td>
      <td><span class="badge badge-${p.estado}">${p.estado}</span></td>
      <td><div class="act-wrap">
        <button class="btn-edit" onclick="editProd('${p.id}')">Editar</button>
        <button class="btn-del"  onclick="confirmDel('productos','${p.id}','${p.nombre}')">Eliminar</button>
      </div></td>
    </tr>`;
  }).join('');
}

function openProdForm(p = null) {
  document.getElementById('prId').value       = p ? p.id : '';
  document.getElementById('prNom').value      = p ? p.nombre : '';
  document.getElementById('prCat').value      = p ? (p.categoria||'') : '';
  document.getElementById('prPrecio').value   = p ? (p.precio||'') : '';
  document.getElementById('prUnidad').value   = p ? (p.unidad_medida||'unidad') : 'unidad';
  document.getElementById('prEst').value      = p ? p.estado : 'activo';
  document.getElementById('prDesc').value     = p ? (p.descripcion||'') : '';
  document.getElementById('errProd').textContent = '';
  document.getElementById('mProdTitle').textContent = p ? 'Editar Producto' : 'Nuevo Producto';
  populateSelects();
  document.getElementById('prPuesto').value = p ? (p.puesto_id||'') : '';
  document.getElementById('mProducto').classList.add('open');
}
function editProd(id) { openProdForm(prdData.find(x=>x.id===id)); }

async function saveProducto() {
  const id  = document.getElementById('prId').value;
  const nom = document.getElementById('prNom').value.trim();
  const err = document.getElementById('errProd');
  if (!nom) { err.textContent='El nombre del producto es obligatorio.'; return; }
  err.textContent = '';
  const p = {
    nombre:        nom,
    categoria:     document.getElementById('prCat').value.trim()||null,
    precio:        document.getElementById('prPrecio').value ? parseFloat(document.getElementById('prPrecio').value) : null,
    unidad_medida: document.getElementById('prUnidad').value,
    puesto_id:     document.getElementById('prPuesto').value||null,
    estado:        document.getElementById('prEst').value,
    descripcion:   document.getElementById('prDesc').value.trim()||null,
  };
  let ok;
  if (id) { ok = await sbUpdate('productos',id,p); if(ok!==null) toast('Producto actualizado','ok'); }
  else    { ok = await sbInsert('productos',p);    if(ok)        toast('Producto registrado','ok'); }
  if (ok !== null) { closeModal('mProducto'); await loadProductos(); renderDash(); }
}

// ═══════════════════════════════════════════════
// PAGOS  (tabla nueva)
// ═══════════════════════════════════════════════
async function loadPagos() {
  const d = await sb('pagos', {
    select: '*,arrendatarios(nombre,apellido),puestos(numero_puesto)',
    order: 'fecha_pago.desc'
  });
  if (!d) return;
  pagData = d;
  renderPagos(d);
}

function renderPagos(list) {
  const tb = document.getElementById('tbPagos');
  const em = document.getElementById('emptyPagos');
  if (!list.length) { tb.innerHTML=''; em.style.display='block'; return; }
  em.style.display = 'none';

  if (isMobile()) {
    tb.innerHTML = '';
    const container = tb.closest('.table-card');
    let cardWrap = container.querySelector('.mobile-cards');
    if (!cardWrap) { cardWrap = document.createElement('div'); cardWrap.className = 'mobile-cards'; container.appendChild(cardWrap); }
    cardWrap.innerHTML = list.map(p => {
      const arr    = p.arrendatarios ? `${p.arrendatarios.nombre} ${p.arrendatarios.apellido}` : null;
      const puesto = p.puestos ? p.puestos.numero_puesto : null;
      const monto  = p.monto!=null ? `B/. ${Number(p.monto).toFixed(2)}` : '–';
      return `<div class="m-card">
        <div class="m-card-top">
          <div>
            <div class="m-card-title" style="color:var(--green);font-size:1.05rem;font-weight:700">${monto}</div>
            <div class="m-card-sub">${fmtDate(p.fecha_pago)}</div>
          </div>
          <span class="badge badge-pago-${p.estado}">${lblPago(p.estado)}</span>
        </div>
        <div class="m-card-rows">
          ${arr    ? `<div class="m-card-row"><span>Arrendatario</span><span>${arr}</span></div>` : ''}
          ${puesto ? `<div class="m-card-row"><span>Puesto</span><span>${puesto}</span></div>` : ''}
          ${p.concepto ? `<div class="m-card-row"><span>Concepto</span><span>${p.concepto}${p.mes_correspondiente?' · '+p.mes_correspondiente:''}</span></div>` : ''}
          <div class="m-card-row"><span>Método</span><span>${p.metodo_pago||'–'}</span></div>
        </div>
        <div class="m-card-actions">
          <button class="btn-edit" onclick="editPago('${p.id}')">Editar</button>
          <button class="btn-del"  onclick="confirmDel('pagos','${p.id}','Pago #${p.id.slice(0,8)}')">Eliminar</button>
        </div>
      </div>`;
    }).join('');
    return;
  }

  const old = tb.closest('.table-card').querySelector('.mobile-cards');
  if (old) old.innerHTML = '';

  tb.innerHTML = list.map(p => {
    const arr    = p.arrendatarios ? `${p.arrendatarios.nombre} ${p.arrendatarios.apellido}` : '–';
    const puesto = p.puestos ? p.puestos.numero_puesto : '–';
    const monto  = p.monto!=null ? `B/. ${Number(p.monto).toFixed(2)}` : '–';
    return `<tr>
      <td style="font-size:.75rem;color:var(--text-muted)">${fmtDate(p.fecha_pago)}</td>
      <td>${arr}</td>
      <td>${puesto}</td>
      <td><div style="font-weight:600">${p.concepto||'–'}</div>
          ${p.mes_correspondiente?`<div style="font-size:.7rem;color:var(--text-muted)">${p.mes_correspondiente}</div>`:''}</td>
      <td style="font-weight:700;color:var(--green)">${monto}</td>
      <td>${p.metodo_pago||'–'}</td>
      <td><span class="badge badge-pago-${p.estado}">${lblPago(p.estado)}</span></td>
      <td><div class="act-wrap">
        <button class="btn-edit" onclick="editPago('${p.id}')">Editar</button>
        <button class="btn-del"  onclick="confirmDel('pagos','${p.id}','Pago #${p.id.slice(0,8)}')">Eliminar</button>
      </div></td>
    </tr>`;
  }).join('');
}

function openPagoForm(p = null) {
  document.getElementById('pagId').value        = p ? p.id : '';
  document.getElementById('pagFecha').value     = p ? (p.fecha_pago||'') : new Date().toISOString().split('T')[0];
  document.getElementById('pagMonto').value     = p ? (p.monto||'') : '';
  document.getElementById('pagConcepto').value  = p ? (p.concepto||'') : 'Renta mensual';
  document.getElementById('pagMes').value       = p ? (p.mes_correspondiente||'') : '';
  document.getElementById('pagMetodo').value    = p ? (p.metodo_pago||'efectivo') : 'efectivo';
  document.getElementById('pagEstado').value    = p ? p.estado : 'pagado';
  document.getElementById('pagNota').value      = p ? (p.nota||'') : '';
  document.getElementById('errPago').textContent = '';
  document.getElementById('mPagoTitle').textContent = p ? 'Editar Pago' : 'Registrar Pago';
  populateSelects();
  document.getElementById('pagArr').value    = p ? (p.arrendatario_id||'') : '';
  document.getElementById('pagPuesto').value = p ? (p.puesto_id||'') : '';
  document.getElementById('mPago').classList.add('open');
}
function editPago(id) { openPagoForm(pagData.find(x=>x.id===id)); }

async function savePago() {
  const id    = document.getElementById('pagId').value;
  const monto = document.getElementById('pagMonto').value;
  const err   = document.getElementById('errPago');
  if (!monto) { err.textContent='El monto es obligatorio.'; return; }
  err.textContent = '';
  const p = {
    fecha_pago:        document.getElementById('pagFecha').value||null,
    arrendatario_id:   document.getElementById('pagArr').value||null,
    puesto_id:         document.getElementById('pagPuesto').value||null,
    monto:             parseFloat(monto),
    concepto:          document.getElementById('pagConcepto').value.trim()||null,
    mes_correspondiente: document.getElementById('pagMes').value.trim()||null,
    metodo_pago:       document.getElementById('pagMetodo').value,
    estado:            document.getElementById('pagEstado').value,
    nota:              document.getElementById('pagNota').value.trim()||null,
  };
  let ok;
  if (id) { ok = await sbUpdate('pagos',id,p); if(ok!==null) toast('Pago actualizado','ok'); }
  else    { ok = await sbInsert('pagos',p);    if(ok)        toast('Pago registrado','ok'); }
  if (ok !== null) { closeModal('mPago'); await loadPagos(); renderDash(); }
}

// ═══════════════════════════════════════════════
// SECTORES  (tabla nueva)
// ═══════════════════════════════════════════════
async function loadSectores() {
  const d = await sb('sectores', { order:'nombre.asc' });
  if (!d) return;
  secData = d;
  renderSectores(d);
}

function renderSectores(list) {
  const tb = document.getElementById('tbSectores');
  const em = document.getElementById('emptySectores');
  if (!list.length) { tb.innerHTML=''; em.style.display='block'; return; }
  em.style.display = 'none';

  if (isMobile()) {
    tb.innerHTML = '';
    const container = tb.closest('.table-card');
    let cardWrap = container.querySelector('.mobile-cards');
    if (!cardWrap) { cardWrap = document.createElement('div'); cardWrap.className = 'mobile-cards'; container.appendChild(cardWrap); }
    cardWrap.innerHTML = list.map(s => `
      <div class="m-card">
        <div class="m-card-top">
          <div>
            <div class="m-card-title" style="color:var(--pink)">${s.nombre}</div>
            ${s.descripcion ? `<div class="m-card-sub">${s.descripcion}</div>` : ''}
          </div>
          <span class="badge ${s.activo?'badge-activo':'badge-inactivo'}">${s.activo?'Activo':'Inactivo'}</span>
        </div>
        <div class="m-card-rows">
          ${s.encargado        ? `<div class="m-card-row"><span>Encargado</span><span>${s.encargado}</span></div>` : ''}
          ${s.capacidad_puestos!=null ? `<div class="m-card-row"><span>Capacidad</span><span>${s.capacidad_puestos} puestos</span></div>` : ''}
        </div>
        <div class="m-card-actions">
          <button class="btn-edit" onclick="editSector('${s.id}')">Editar</button>
          <button class="btn-del"  onclick="confirmDel('sectores','${s.id}','${s.nombre}')">Eliminar</button>
        </div>
      </div>`).join('');
    return;
  }

  const old = tb.closest('.table-card').querySelector('.mobile-cards');
  if (old) old.innerHTML = '';

  tb.innerHTML = list.map(s => `<tr>
    <td><span style="font-weight:700;color:var(--pink)">${s.nombre}</span></td>
    <td>${s.descripcion||'–'}</td>
    <td>${s.capacidad_puestos!=null?s.capacidad_puestos:'–'}</td>
    <td>${s.encargado||'–'}</td>
    <td><span class="badge ${s.activo?'badge-activo':'badge-inactivo'}">${s.activo?'Activo':'Inactivo'}</span></td>
    <td><div class="act-wrap">
      <button class="btn-edit" onclick="editSector('${s.id}')">Editar</button>
      <button class="btn-del"  onclick="confirmDel('sectores','${s.id}','${s.nombre}')">Eliminar</button>
    </div></td>
  </tr>`).join('');
}

function openSectorForm(s = null) {
  document.getElementById('secId').value        = s ? s.id : '';
  document.getElementById('secNombre').value    = s ? s.nombre : '';
  document.getElementById('secDesc').value      = s ? (s.descripcion||'') : '';
  document.getElementById('secCap').value       = s ? (s.capacidad_puestos||'') : '';
  document.getElementById('secEnc').value       = s ? (s.encargado||'') : '';
  document.getElementById('secActivo').value    = s ? (s.activo?'true':'false') : 'true';
  document.getElementById('errSector').textContent = '';
  document.getElementById('mSectorTitle').textContent = s ? 'Editar Sector' : 'Nuevo Sector';
  document.getElementById('mSector').classList.add('open');
}
function editSector(id) { openSectorForm(secData.find(x=>x.id===id)); }

async function saveSector() {
  const id  = document.getElementById('secId').value;
  const nom = document.getElementById('secNombre').value.trim();
  const err = document.getElementById('errSector');
  if (!nom) { err.textContent='El nombre del sector es obligatorio.'; return; }
  err.textContent = '';
  const s = {
    nombre:            nom,
    descripcion:       document.getElementById('secDesc').value.trim()||null,
    capacidad_puestos: document.getElementById('secCap').value ? parseInt(document.getElementById('secCap').value) : null,
    encargado:         document.getElementById('secEnc').value.trim()||null,
    activo:            document.getElementById('secActivo').value === 'true',
  };
  let ok;
  if (id) { ok = await sbUpdate('sectores',id,s); if(ok!==null) toast('Sector actualizado','ok'); }
  else    { ok = await sbInsert('sectores',s);    if(ok)        toast('Sector registrado','ok'); }
  if (ok !== null) { closeModal('mSector'); await loadSectores(); renderDash(); }
}

// ═══════════════════════════════════════════════
// ELIMINAR
// ═══════════════════════════════════════════════
function confirmDel(table, id, label) {
  // Sin avatar — modo genérico
  document.getElementById('deleteVisual').style.display = 'none';
  document.getElementById('deleteLabel').style.display  = 'none';
  document.getElementById('deleteMsg').textContent =
    `¿Seguro que deseas eliminar "${label}"? Esta acción no se puede deshacer.`;
  document.getElementById('btnDel').textContent = 'Eliminar';
  document.getElementById('btnDel').onclick = async () => {
    const ok = await sbDelete(table, id);
    if (ok !== null) {
      toast('Registro eliminado', 'ok');
      closeModal('mDelete');
      await loadAll();
    }
  };
  document.getElementById('mDelete').classList.add('open');
}

function confirmDelAdmin(id, username, avatarUrl) {
  if (!canDeleteAdmins()) { toast('No tienes permiso para eliminar administradores.', 'err'); return; }

  // Mostrar avatar del admin
  const visual  = document.getElementById('deleteVisual');
  const wrap    = document.getElementById('deleteAvatarWrap');
  const labelEl = document.getElementById('deleteLabel');
  visual.style.display  = 'flex';
  labelEl.style.display = 'block';
  labelEl.textContent   = username;
  wrap.innerHTML = '';
  wrap.style.background = 'var(--pink)';
  if (avatarUrl) {
    const img = document.createElement('img');
    img.src = avatarUrl;
    img.style.cssText = 'width:56px;height:56px;object-fit:cover;border-radius:50%;display:block;';
    img.onerror = () => { wrap.innerHTML = username.substring(0,2).toUpperCase(); };
    wrap.appendChild(img);
  } else {
    wrap.textContent = username.substring(0, 2).toUpperCase();
  }

  document.getElementById('deleteMsg').textContent =
    `Esta acción eliminará permanentemente la cuenta de "${username}" y no se puede deshacer.`;
  document.getElementById('btnDel').textContent = 'Eliminar admin';
  document.getElementById('btnDel').onclick = async () => {
    const result = await authDeleteAdmin(id);
    if (!result.ok) { toast(result.msg, 'err'); return; }
    toast(`Admin "${username}" eliminado`, 'ok');
    closeModal('mDelete');
    await renderAdminList();
  };
  document.getElementById('mDelete').classList.add('open');
}

// ── Helpers ────────────────────────────────────
function lblEstado(s) {
  return {disponible:'Disponible',arrendado:'Arrendado',mantenimiento:'Mantenimiento'}[s]||s;
}
function lblPago(s) {
  return {pagado:'Pagado',pendiente:'Pendiente',anulado:'Anulado'}[s]||s;
}
function fmtDate(d) {
  if (!d) return '–';
  return new Date(d).toLocaleDateString('es-PA',{year:'numeric',month:'short',day:'numeric'});
}