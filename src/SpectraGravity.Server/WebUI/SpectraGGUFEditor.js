// ═══ SPECTRA GGUF EDITOR — script.js ═══════════════════════════════

let metadataKeys = [];
let pendingChanges = {}; // map of keyName -> { type, value, action: 'add'|'edit'|'delete' }
let currentFileName = "";

// ─── BOOT SEQUENCE ──────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  initBootCanvas();
  const fill = document.getElementById('bootBarFill');
  const overlay = document.getElementById('bootOverlay');
  const mainUI = document.getElementById('mainUI');
  const bootStatus = document.getElementById('bootStatus');

  setTimeout(() => { fill.style.width = '100%'; }, 400);
  setTimeout(() => { if(bootStatus) bootStatus.textContent = 'NEURAL PROTOCOL VERIFIED'; }, 1000);
  setTimeout(() => {
    overlay.style.opacity = '0';
    mainUI.classList.remove('hidden');
    setTimeout(() => {
      overlay.remove();
      initUI();
      console.log("UE_EDITOR_READY"); // Tell C++ we are ready to receive data
    }, 600);
  }, 1600);
});

// ─── INIT UI ────────────────────────────────────────────────────────────
function initUI() {
  updateClock();
  setInterval(updateClock, 1000);
  addLog('SYS', 'Editor UI initialized');
  addLog('BRIDGE', 'Awaiting UE file handshake...');
}

// ─── CLOCK ──────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  document.getElementById('sysClock').textContent =
    `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

// ─── RENDER METADATA LIST ───────────────────────────────────────────────
function renderMetadataList(searchQuery = '') {
  const list = document.getElementById('kvList');
  list.innerHTML = '';
  
  if (metadataKeys.length === 0 && Object.keys(pendingChanges).length === 0) {
    list.innerHTML = '<div class="empty-state">NO METADATA KEYS FOUND</div>';
    return;
  }
  
  // Combine original keys with pending additions/edits, filter out deleted
  let displayKeys = [...metadataKeys];
  
  // Apply pending changes
  for (const [keyName, change] of Object.entries(pendingChanges)) {
    if (change.action === 'delete') {
      displayKeys = displayKeys.filter(k => k.key !== keyName);
    } else if (change.action === 'add') {
      displayKeys.push({ key: keyName, type: change.type, value: change.value, _isPending: true });
    } else if (change.action === 'edit') {
      const idx = displayKeys.findIndex(k => k.key === keyName);
      if (idx !== -1) {
        displayKeys[idx] = { ...displayKeys[idx], value: change.value, _isPending: true };
      }
    }
  }
  
  // Sort alphabetically by key
  displayKeys.sort((a, b) => a.key.localeCompare(b.key));
  
  // Filter by search
  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    displayKeys = displayKeys.filter(k => k.key.toLowerCase().includes(q) || String(k.value).toLowerCase().includes(q));
  }
  
  displayKeys.forEach(m => {
    const div = document.createElement('div');
    div.className = `kv-item ${m._isPending ? 'modified' : ''}`;
    
    // Format literal escaped newlines and quotes
    let displayVal = String(m.value);
    displayVal = displayVal.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\"/g, '"');
    
    // Truncate only extremely long strings to prevent lag
    if (displayVal.length > 8000) displayVal = displayVal.substring(0, 8000) + '...';
    
    div.innerHTML = `
      <div class="kv-col-key" title="${m.key}">${m.key}</div>
      <div class="kv-col-type">${m.type}</div>
      <div class="kv-col-val" onclick="openEditModal('${m.key}', '${m.type}', \`${m.value}\`)">${displayVal}</div>
      <div class="kv-col-act">
        <button class="icon-btn danger" style="padding: 2px 6px;" onclick="deleteKey('${m.key}')" title="Delete Key">✕</button>
      </div>
    `;
    list.appendChild(div);
  });
  
  updatePendingIndicator();
}

function filterKeys() {
  const q = document.getElementById('searchInput').value;
  renderMetadataList(q);
}

// ─── ACTIONS ────────────────────────────────────────────────────────────

function addMetadataKey() {
  const keyName = document.getElementById('newKeyName').value.trim();
  const keyType = document.getElementById('newKeyType').value;
  const keyValue = document.getElementById('newKeyValue').value;
  
  if (!keyName) {
    flash('◈ ERROR: KEY NAME REQUIRED');
    return;
  }
  
  // Check if it already exists in original or pending
  const existsOrg = metadataKeys.some(k => k.key === keyName);
  const existsPending = pendingChanges[keyName];
  
  if (existsOrg && (!existsPending || existsPending.action !== 'delete')) {
    flash('◈ KEY ALREADY EXISTS. USE EDIT INSTEAD.');
    return;
  }
  
  pendingChanges[keyName] = { type: keyType, value: keyValue, action: existsOrg ? 'edit' : 'add' };
  
  document.getElementById('newKeyName').value = '';
  document.getElementById('newKeyValue').value = '';
  
  renderMetadataList(document.getElementById('searchInput').value);
  addLog('EDIT', `Injected key: ${keyName}`, 'ok');
  flash(`◈ KEY INJECTED: ${keyName}`);
}

function deleteKey(keyName) {
  if (confirm(`Delete key '${keyName}'? This will be applied on save.`)) {
    // If it was just added in this session, remove it from pending
    if (pendingChanges[keyName] && pendingChanges[keyName].action === 'add') {
      delete pendingChanges[keyName];
    } else {
      pendingChanges[keyName] = { action: 'delete' };
    }
    
    renderMetadataList(document.getElementById('searchInput').value);
    addLog('DELETE', `Marked for deletion: ${keyName}`, 'warn');
    flash(`◈ MARKED DELETED: ${keyName}`);
  }
}

function saveChanges() {
  const changesCount = Object.keys(pendingChanges).length;
  if (changesCount === 0) {
    flash('◈ NO CHANGES TO SAVE');
    return;
  }
  
  if (confirm(`Commit ${changesCount} changes to the GGUF file?`)) {
    // Construct payload
    const payload = {
      file: currentFileName,
      changes: Object.keys(pendingChanges).map(k => ({
        key: k,
        ...pendingChanges[k]
      }))
    };
    
    // Send to UE via Base64 to avoid quote escaping issues
    const base64Payload = btoa(JSON.stringify(payload));
    console.log(`UE_SAVE_GGUF_METADATA:${base64Payload}`);
    
    addLog('SYS', `Sent commit request for ${changesCount} keys`);
    flash('◈ COMMITTING TO DISK...');
  }
}

function updatePendingIndicator() {
  const count = Object.keys(pendingChanges).length;
  document.getElementById('pendingCount').textContent = count;
  const dot = document.querySelector('.changes-dot');
  if (count > 0) {
    dot.style.background = 'var(--magenta)';
    dot.style.boxShadow = '0 0 8px var(--magenta)';
  } else {
    dot.style.background = 'rgba(255,255,255,0.2)';
    dot.style.boxShadow = 'none';
  }
}

// ─── MODAL EDITING ──────────────────────────────────────────────────────

let currentEditKey = null;

function openEditModal(key, type, value) {
  currentEditKey = key;
  document.getElementById('editModalKey').textContent = key;
  document.getElementById('editModalType').textContent = type;
  document.getElementById('editModalValue').value = value;
  
  document.getElementById('editModal').classList.remove('hidden');
}

function closeEditModal() {
  currentEditKey = null;
  document.getElementById('editModal').classList.add('hidden');
}

function commitEditModal() {
  if (!currentEditKey) return;
  const newVal = document.getElementById('editModalValue').value;
  const type = document.getElementById('editModalType').textContent;
  
  // Find original value
  const org = metadataKeys.find(k => k.key === currentEditKey);
  
  if (org && String(org.value) === String(newVal)) {
    // If it was previously pending edit, and now matches original, remove pending
    if (pendingChanges[currentEditKey] && pendingChanges[currentEditKey].action === 'edit') {
      delete pendingChanges[currentEditKey];
    }
  } else {
    pendingChanges[currentEditKey] = { type: type, value: newVal, action: org ? 'edit' : 'add' };
  }
  
  closeEditModal();
  renderMetadataList(document.getElementById('searchInput').value);
  addLog('EDIT', `Modified key: ${currentEditKey}`);
}

// ─── UE BRIDGE: C++ → JS ───────────────────────────────────────────────

window.updateFromUEBase64 = function(base64) {
  try {
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    window.updateFromUE(new TextDecoder().decode(bytes));
  } catch(e) { addLog('ERROR', 'Base64 decode failed', 'err'); }
};

// Expected JSON format:
// {
//   "file": "model.gguf",
//   "stats": { "version": 3, "tensors": 291, "kvCount": 24, "alignment": 32 },
//   "metadata": [
//     { "key": "general.name", "type": "String", "value": "Llama 3" }, ...
//   ]
// }
window.updateFromUE = function(jsonData) {
  try {
    const d = JSON.parse(jsonData);
    
    if (d.status === "save_complete") {
      addLog('SYS', 'Save successful', 'ok');
      flash('◈ CHANGES SAVED TO DISK');
      pendingChanges = {};
      updatePendingIndicator();
      return;
    }
    
    if (d.status === "save_error") {
      addLog('ERROR', d.message || 'Save failed', 'err');
      flash('◈ ERROR SAVING FILE');
      return;
    }

    if (d.file) {
      currentFileName = d.file;
      document.getElementById('loadedFileBadge').textContent = d.file.toUpperCase();
      
      if (d.stats) {
        document.getElementById('statVersion').textContent = `v${d.stats.version}`;
        document.getElementById('statTensors').textContent = d.stats.tensors;
        document.getElementById('statKVCount').textContent = d.stats.kvCount;
        document.getElementById('statAlignment').textContent = d.stats.alignment;
      }
      
      if (d.metadata) {
        metadataKeys = d.metadata;
        pendingChanges = {}; // Reset changes on new file load
        renderMetadataList();
        addLog('SYS', `Loaded ${d.metadata.length} keys from ${d.file}`);
      }
    }
    
  } catch (e) {
    addLog('ERROR', `updateFromUE parse failed: ${e.message}`, 'err');
  }
};

// ─── LOG STREAM ─────────────────────────────────────────────────────────
const MAX_LOGS = 40;
function addLog(tag, msg, type = 'ok') {
  const stream = document.getElementById('logStream');
  if (!stream) return;
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const ts = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  const div = document.createElement('div');
  div.className = 'log-line';
  div.innerHTML = `[${ts}] <span class="${type}">${tag}</span> ${msg}`;
  stream.appendChild(div);
  if (stream.children.length > MAX_LOGS) stream.removeChild(stream.firstChild);
  stream.scrollTop = stream.scrollHeight;
}

// ─── FLASH NOTIFICATION ─────────────────────────────────────────────────
let flashTimeout;
function flash(msg) {
  const existing = document.querySelector('.flash-note');
  if (existing) existing.remove();
  clearTimeout(flashTimeout);
  const el = document.createElement('div');
  el.className = 'flash-note';
  el.textContent = msg;
  document.body.appendChild(el);
  flashTimeout = setTimeout(() => el.remove(), 2400);
}

// ─── CLOSE WIDGET ───────────────────────────────────────────────────────
function closeWidget() {
  if (Object.keys(pendingChanges).length > 0) {
    if (!confirm("You have unsaved changes. Are you sure you want to exit?")) {
      return;
    }
  }
  console.log('UE_CLOSE_WIDGET:spectra_gguf_editor');
  addLog('SYS', 'Close widget requested', 'warn');
  flash('◈ CLOSING EDITOR...');
}

// ─── BOOT CANVAS (particles) ────────────────────────────────────────────
function initBootCanvas() {
  const c = document.getElementById('bootCanvas');
  if (!c) return;
  const ctx = c.getContext('2d');
  let w, h, particles = [];

  function resize() {
    w = c.width = window.innerWidth;
    h = c.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);

  for (let i = 0; i < 60; i++) {
    particles.push({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.5, vy: (Math.random() - 0.5) * 0.5,
      r: Math.random() * 2 + 0.5, a: Math.random() * 0.5 + 0.1
    });
  }

  function draw() {
    ctx.clearRect(0, 0, w, h);
    particles.forEach(p => {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0) p.x = w; if (p.x > w) p.x = 0;
      if (p.y < 0) p.y = h; if (p.y > h) p.y = 0;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(0, 243, 255, ${p.a})`;
      ctx.fill();
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r * 3, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(0, 243, 255, ${p.a * 0.15})`;
      ctx.fill();
    });
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx*dx + dy*dy);
        if (dist < 150) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(0, 243, 255, ${0.08 * (1 - dist/150)})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      }
    }
    if (document.getElementById('bootOverlay')) requestAnimationFrame(draw);
  }
  draw();
}
