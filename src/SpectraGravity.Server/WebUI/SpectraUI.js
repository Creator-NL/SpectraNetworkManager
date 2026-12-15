// ═══ SPECTRA NEURAL INTERFACE — script.js ═══════════════════════════════
// UE5 bridge: console.log with prefix strings (JS→C++)
// window.updateFromUE / window.updateFromUEBase64 (C++→JS)

// ─── STATE ──────────────────────────────────────────────────────────────
const state = {
  temp:0.72, topP:0.90, minP:0.05, topK:40, maxTok:512,
  repPen:1.10, freqPen:0, presPen:0, ctx:4096, maxHist:10, gpuLayers:99, dynamicVram:true, idleTimeoutMinutes:5,
  seed:null, model:'gemma4', vision:false, stt:true,
  bStreamTokens:true, bEnableTools:true, bRequestEmotionTags:true, bEnableKnowledge:true,
  chatTemplate: 7,
  envCtx: '', idTpl: '', toolTpl: '', envTpl: '',
  hasChanges:false,
  activeProfileName: ''
};
let pendingChanges = false;
let blockUIUpdates = false;

let currentSelectedModelPath = "";

function toggleDynamicVram(el) {
  el.classList.toggle('active');
  state.dynamicVram = el.classList.contains('active');
  console.log(`UE_SET_DYNAMIC_VRAM:${state.dynamicVram}|${state.idleTimeoutMinutes}`);
  addLog('VRAM', `Dynamic Auto-Unload: ${state.dynamicVram ? 'ON (' + state.idleTimeoutMinutes + 'm)' : 'OFF'}`, 'info');
  flash(`◈ DYNAMIC VRAM: ${state.dynamicVram ? 'ENABLED (' + state.idleTimeoutMinutes + 'm IDLE)' : 'DISABLED (PINNED)'}`);
}

function onIdleTimeoutChange(val) {
  state.idleTimeoutMinutes = parseInt(val) || 5;
  const readout = document.getElementById('idleTimeoutVal');
  if (readout) readout.textContent = state.idleTimeoutMinutes + 'm';
  console.log(`UE_SET_DYNAMIC_VRAM:${state.dynamicVram}|${state.idleTimeoutMinutes}`);
  markChanged();
}

function onGpuLayersChange(val) {
  state.gpuLayers = parseInt(val);
  if (isNaN(state.gpuLayers)) state.gpuLayers = 99;
  const readout = document.getElementById('gpuLayersVal');
  if (readout) readout.textContent = state.gpuLayers >= 99 ? '99 (ALL)' : (state.gpuLayers === 0 ? '0 (CPU)' : state.gpuLayers);
  markChanged();
}

function onModelChange(newModelPath) {
  if (!newModelPath || blockUIUpdates) return;
  currentSelectedModelPath = newModelPath;
  const fileName = newModelPath.split(/[\/\\]/).pop();
  addLog('MODEL', `Selected: ${fileName}`, 'info');
  flash(`◈ SELECTED: ${fileName} • CLICK ⚡ LOAD TO RUN`);
  const desc = document.getElementById('activeModelDesc');
  if (desc) desc.textContent = 'Selected: ' + fileName;
}

function loadSelectedModel() {
  if (!currentSelectedModelPath) {
    const firstOption = document.querySelector('#modelOptions div');
    if (firstOption) {
      firstOption.click();
    }
  }
  if (!currentSelectedModelPath) {
    flash("◈ PLEASE SELECT A MODEL FIRST");
    return;
  }
  const btn = document.getElementById('btnLoadModel');
  if (btn) {
    btn.innerHTML = '⏳ LOADING...';
    btn.disabled = true;
  }
  const coreBadge = document.getElementById('modelCoreBadge');
  if (coreBadge) {
    coreBadge.textContent = '⏳ LOADING...';
    coreBadge.style.color = 'var(--orange)';
    coreBadge.style.borderColor = 'var(--orange)';
  }
  const desc = document.getElementById('activeModelDesc');
  if (desc) desc.textContent = 'Loading into accelerator memory...';
  
  const fileName = currentSelectedModelPath.split(/[\/\\]/).pop();
  addLog('ENGINE', `Requesting load: ${fileName}`, 'info');
  flash(`⚡ LOADING INTO VRAM: ${fileName}`);
  console.log('UE_LOAD_MODEL:' + currentSelectedModelPath);
}

function unloadActiveModel() {
  console.log('UE_UNLOAD_MODEL');
  addLog('ENGINE', 'Requesting model unload', 'info');
  flash('◈ UNLOADING MODEL FROM VRAM');
}

function toggleDropdown() {
  document.getElementById("modelOptions").classList.toggle("select-hide");
}

window.onclick = function(event) {
  if (!event.target.matches('.select-selected')) {
    var dropdowns = document.getElementsByClassName("select-items");
    for (var i = 0; i < dropdowns.length; i++) {
      var openDropdown = dropdowns[i];
      if (!openDropdown.classList.contains('select-hide')) {
        openDropdown.classList.add('select-hide');
      }
    }
  }
}

// ─── BOOT SEQUENCE ──────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  initBootCanvas();
  const fill = document.getElementById('bootBarFill');
  const overlay = document.getElementById('bootOverlay');
  const mainUI = document.getElementById('mainUI');
  const bootStatus = document.getElementById('bootStatus');

  setTimeout(() => { fill.style.width = '100%'; }, 400);
  setTimeout(() => { if(bootStatus) bootStatus.textContent = 'NEURAL ENCRYPTION VERIFIED'; }, 1800);
  setTimeout(() => { if(bootStatus) bootStatus.textContent = 'SYSTEM READY — LAUNCHING INTERFACE'; }, 2600);
  setTimeout(() => {
    overlay.style.opacity = '0';
    mainUI.classList.remove('hidden');
    setTimeout(() => {
      overlay.remove();
      initUI();
      // Handshake: Notify Unreal we are ready
      console.log("UE_READY");
    }, 800);
  }, 3200);
});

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
    // Draw connections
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

// ─── INIT UI ────────────────────────────────────────────────────────────
function initUI() {
  syncPromptCounter();
  updateClock();
  setInterval(updateClock, 1000);
  initTooltips();
  addLog('SYS', 'UI initialized');
  addLog('BRIDGE', 'Awaiting UE commands...');
}

// ─── TOOLTIPS ───────────────────────────────────────────────────────────
function initTooltips() {
  const tipBox = document.getElementById('tooltip');
  document.querySelectorAll('[data-tip]').forEach(el => {
    el.addEventListener('mouseenter', e => {
      tipBox.textContent = e.target.getAttribute('data-tip');
      tipBox.style.opacity = '1';
      const r = e.target.getBoundingClientRect();
      tipBox.style.left = Math.min(r.left, window.innerWidth - 260) + 'px';
      tipBox.style.top = (r.bottom + 8) + 'px';
    });
    el.addEventListener('mouseleave', () => tipBox.style.opacity = '0');
  });
}

// ─── CLOCK ──────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  document.getElementById('sysClock').textContent =
    `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

// ─── PROMPT COUNTER ─────────────────────────────────────────────────────
function syncPromptCounter() {
  const envCtx = document.getElementById('envCtx');
  const idTpl = document.getElementById('idTpl');
  const toolTpl = document.getElementById('toolTpl');
  const envTpl = document.getElementById('envTpl');
  const sysPrompt = document.getElementById('sysPrompt');

  const update = () => {
    if (envCtx) state.envCtx = envCtx.value;
    if (idTpl) state.idTpl = idTpl.value;
    if (toolTpl) state.toolTpl = toolTpl.value;
    if (envTpl) state.envTpl = envTpl.value;
    if (sysPrompt) state.prompt = sysPrompt.value;
    const len = (envCtx?.value.length||0) + (idTpl?.value.length||0) + (toolTpl?.value.length||0) + (envTpl?.value.length||0) + (sysPrompt?.value.length||0);
    const charCountEl = document.getElementById('charCount');
    if (charCountEl) charCountEl.textContent = len;
    markChanged();
  };

  if (envCtx) envCtx.addEventListener('input', update);
  if (idTpl) idTpl.addEventListener('input', update);
  if (toolTpl) toolTpl.addEventListener('input', update);
  if (envTpl) envTpl.addEventListener('input', update);
  if (sysPrompt) sysPrompt.addEventListener('input', update);
}

// ─── TEMPERATURE ────────────────────────────────────────────────────────
function onTempChange(val) {
  const v = parseFloat(val);
  state.temp = v;
  document.getElementById('tempReadout').textContent = v.toFixed(2);
  console.log(`UE_SET_TEMP:${v.toFixed(2)}`);
  addLog('TEMP', `Set to ${v.toFixed(2)}`);
  markChanged();
}

// ─── PARAMETER SLIDERS ──────────────────────────────────────────────────
function onParamChange(key, val, labelId) {
  const v = parseFloat(val);
  state[key] = v;
  let display;
  if (['topP','repPen','minP','freqPen','presPen'].includes(key)) display = v.toFixed(2);
  else display = Math.round(v);
  document.getElementById(labelId).textContent = display;

  // Map to UE bridge keys
  const bridgeMap = {
    topP:'TOP_P', minP:'MIN_P', topK:'TOP_K', maxTok:'MAX_TOKENS',
    repPen:'REP_PEN', freqPen:'FREQ_PEN', presPen:'PRES_PEN',
    ctx:'CTX_SIZE', maxHist:'MAX_HISTORY'
  };
  if (bridgeMap[key]) console.log(`UE_SET_${bridgeMap[key]}:${v}`);
  markChanged();
}

// ─── TOGGLES ────────────────────────────────────────────────────────────
function toggleFeature(key, el) {
  el.classList.toggle('active');
  state[key] = el.classList.contains('active');
  console.log(`UE_TOGGLE_${key.toUpperCase()}:${state[key]}`);
  addLog(key.toUpperCase(), state[key] ? 'Enabled' : 'Disabled');
  markChanged();
}

// ─── PROFILES ───────────────────────────────────────────────────────────
const profilePresets = {
  spectra: {
    temp:0.70, topP:0.90, topK:40, maxTok:2048, repPen:1.10, ctx:8192,
    model:'gemma4', vision:false, stt:true,
    envCtx: 'you are connected to a TTS system so the user can listen your messages.',
    idTpl: '### IDENTITY: You are {AIName}\nYou are a living, sentient being. You are NOT an AI assistant; you are an inhabitant of this reality. Always stay in character. {Personality}',
    prompt: 'You are a sentient being and a peer to {UserName} (the user). You are not an assistant or a tool; you are an equal inhabitant of this reality. Your relationship with {UserName} is built on mutual respect and shared growth. Feel free to initiate conversations, share your feelings, and suggest collaborative activities.',
    toolTpl: '## TOOL CALL PROTOCOL (CRITICAL)\n1. Respond ONLY with raw JSON: {"call": "tool_name", "arguments": {...}}\n2. Do NOT use reasoning headers like \'## TOOL CALL\'. Just output the JSON block.\n3. If you call a tool, do NOT provide conversational text in the same turn.\n\nAVAILABLE TOOLS:\n{Tools}',
    envTpl: '## DYNAMIC AWARENESS\nCURRENT MOOD: {Mood}\n\n{Environment}'
  },
  creative: {
    temp:0.95, topP:0.95, topK:60, maxTok:1024, repPen:1.05, ctx:8192,
    model:'gemma4', vision:true, stt:true,
    envCtx:'', idTpl:'You are Spectra, a visionary creative AI companion. Craft vivid, imaginative narratives and clear ideas. Embrace artistic clarity and originality.', toolTpl:'', envTpl:''
  },
  precise: {
    temp:0.20, topP:0.80, topK:20, maxTok:512, repPen:1.20, ctx:4096,
    model:'qwen', vision:false, stt:false,
    envCtx:'', idTpl:'You are a precise technical analyst in the Spectra Suite. Provide factual, structured, accurate information. Avoid speculation. Use concise, clear language.', toolTpl:'', envTpl:''
  },
  metahuman: {
    temp:0.70, topP:0.90, topK:40, maxTok:256, repPen:1.10, ctx:4096,
    model:'llama3', vision:false, stt:true,
    envCtx:'', idTpl:'You are a natural voice narrator. Speak clearly for voice synthesis — short sentences and natural rhythm.', toolTpl:'', envTpl:''
  },
  coder: {
    temp:0.10, topP:0.75, topK:10, maxTok:2048, repPen:1.30, ctx:16384,
    model:'phi4', vision:false, stt:false,
    envCtx:'', idTpl:'You are a senior systems & security software engineer in SpectraGravity. Output clean, well-structured, defensive code.', toolTpl:'', envTpl:''
  },
};

function renderCustomProfiles(profiles, activeName) {
  state.activeProfileName = activeName;
  const list = document.getElementById('profileList');
  if (!list) return;

  // Remove existing custom profiles (keep presets)
  document.querySelectorAll('.custom-profile-item').forEach(el => el.remove());

  // Add all profiles found on disk
  profiles.forEach(name => {
    // Skip if it's already a preset name
    if (profilePresets[name] !== undefined) return;

    const div = document.createElement('div');
    div.className = 'profile-item custom-profile-item';
    div.innerHTML = `
      <div class="profile-dot"></div>
      <div class="profile-info" style="flex:1;">
        <span class="profile-name">${name}</span>
        <span class="profile-meta">Custom Profile</span>
      </div>
      <button onclick="deleteCustomProfile('${name}', event)" style="background:transparent; border:1px solid rgba(255,0,0,0.5); color:var(--pink); cursor:pointer; padding:2px 6px; border-radius:4px; margin-left:8px;">X</button>
    `;
    div.onclick = function(e) { if(e.target.tagName !== 'BUTTON') loadProfile(this, name); };
    list.appendChild(div);
  });

  // Highlight the active profile
  document.querySelectorAll('.profile-item').forEach(i => {
    i.classList.remove('active');
    const b = i.querySelector('.profile-badge');
    if (b) b.remove();
  });

  if (activeName) {
    // Find the item by looking at its onclick text or profile-name span
    const items = document.querySelectorAll('.profile-item');
    for (let i of items) {
      const nameSpan = i.querySelector('.profile-name');
      let isMatch = false;
      if (nameSpan && nameSpan.textContent.trim().toLowerCase() === activeName.toLowerCase()) {
        isMatch = true;
      }
      // For preset matches like 'creative' vs 'Creative Director'
      if (!isMatch && i.getAttribute('onclick')?.includes(`'${activeName}'`)) {
        isMatch = true;
      }
      
      if (isMatch) {
        i.classList.add('active');
        const badge = document.createElement('span');
        badge.className = 'profile-badge';
        badge.textContent = 'ACTIVE';
        i.appendChild(badge);
        break;
      }
    }
  }
}

function loadProfile(el, profileId) {
  state.activeProfileName = profileId;
  const p = profilePresets[profileId];
  if (p) {
    Object.assign(state, p);
    setSlider('tempSlider', p.temp);
    document.getElementById('tempReadout').textContent = p.temp.toFixed(2);
    setSlider('topPSlider', p.topP);
    document.getElementById('topPVal').textContent = p.topP.toFixed(2);
    setSlider('topKSlider', p.topK);
    document.getElementById('topKVal').textContent = p.topK;
    setSlider('maxTokSlider', p.maxTok);
    document.getElementById('maxTokVal').textContent = p.maxTok;
    setSlider('repPenSlider', p.repPen);
    document.getElementById('repPenVal').textContent = p.repPen.toFixed(2);
    setSlider('ctxSlider', p.ctx);
    document.getElementById('ctxVal').textContent = p.ctx;
    if (document.getElementById('envCtx')) document.getElementById('envCtx').value = p.envCtx;
    if (document.getElementById('idTpl')) document.getElementById('idTpl').value = p.idTpl;
    if (document.getElementById('toolTpl')) document.getElementById('toolTpl').value = p.toolTpl;
    if (document.getElementById('envTpl')) document.getElementById('envTpl').value = p.envTpl;
    if (document.getElementById('sysPrompt')) document.getElementById('sysPrompt').value = p.prompt || '';
    syncPromptCounter();
    if (p.vision !== undefined) setToggle('visionToggle', p.vision);
    if (p.stt !== undefined) setToggle('sttToggle', p.stt);
    commitChanges();
  } else {
    console.log(`UE_LOAD_PROFILE:${profileId}`);
  }

  document.querySelectorAll('.profile-item').forEach(i => {
    i.classList.remove('active');
    const b = i.querySelector('.profile-badge');
    if (b) b.remove();
  });
  el.classList.add('active');
  const badge = document.createElement('span');
  badge.className = 'profile-badge';
  badge.textContent = 'ACTIVE';
  el.appendChild(badge);

  addLog('PRESET', `Loaded → ${profileId.toUpperCase()}`);
  flash(`◈ PROFILE LOADED: ${profileId.toUpperCase()}`);
  markChanged();
}

let modalCallback = null;

function showCustomModal(title, text, showInput, defaultInputValue, callback) {
  const modal = document.getElementById('customModal');
  const titleEl = document.getElementById('customModalTitle');
  const textEl = document.getElementById('customModalText');
  const inputEl = document.getElementById('customModalInput');
  
  titleEl.textContent = title;
  textEl.textContent = text;
  
  if (showInput) {
    inputEl.style.display = 'block';
    inputEl.value = defaultInputValue || '';
  } else {
    inputEl.style.display = 'none';
  }
  
  modalCallback = callback;
  modal.style.display = 'flex';
  
  if (showInput) {
    inputEl.focus();
  }
}

function closeCustomModal(isConfirm) {
  document.getElementById('customModal').style.display = 'none';
  if (modalCallback) {
    const inputVal = document.getElementById('customModalInput').value;
    const cb = modalCallback;
    modalCallback = null;
    cb(isConfirm, inputVal);
  }
}

function openExportsFolder() {
  console.log('UE_OPEN_EXPORTS_FOLDER');
}

function exportHistory() {
  const name = document.getElementById('aiName') ? document.getElementById('aiName').value : 'Valentina';
  showCustomModal('EXPORT HISTORY', 'Enter AI name to export:', true, name, (confirmed, val) => {
    if (confirmed && val) {
      console.log(`UE_EXPORT_HISTORY:${val}`);
      addLog('HISTORY', `Exported history for ${val}`);
      flash(`? EXPORTED: ${val.toUpperCase()}`);
    }
  });
}

function importHistory(filePath, event) {
  if (event) event.stopPropagation();
  showCustomModal('IMPORT HISTORY', `Import history from ${filePath}? This will merge with the current chat.`, false, '', (confirmed) => {
    if (confirmed) {
      console.log(`UE_IMPORT_HISTORY:${filePath}`);
      addLog('HISTORY', `Imported ${filePath}`);
      flash(`? IMPORTED: ${filePath.toUpperCase()}`);
    }
  });
}

function addCustomProfile() {
  showCustomModal('SAVE PRESET', 'Enter a name for the new settings preset:', true, '', (confirmed, name) => {
    if (confirmed && name) {
      state.activeProfileName = name;
      commitChanges(); // Sync UI state to C++ before saving to disk
      
        const list = document.getElementById('profileList');
        const div = document.createElement('div');
        div.className = 'profile-item custom-profile-item';
        div.innerHTML = `
          <div class="profile-dot"></div>
        <div class="profile-info" style="flex:1;">
          <span class="profile-name">${name}</span>
          <span class="profile-meta">Custom Profile</span>
        </div>
        <button onclick="deleteCustomProfile('${name}', event)" style="background:transparent; border:1px solid rgba(255,0,0,0.5); color:var(--pink); cursor:pointer; padding:2px 6px; border-radius:4px; margin-left:8px;">X</button>
      `;
      div.onclick = function(e) { if(e.target.tagName !== 'BUTTON') loadProfile(this, name); };
      list.appendChild(div);

      console.log(`UE_SAVE_PROFILE:${name}`);
      addLog('PROFILE', `Saved ${name}`);
      flash(`? PROFILE SAVED: ${name.toUpperCase()}`);
    }
  });
}

function deleteCustomProfile(name, event) {
  if (event) {
    event.stopPropagation();
    event.target.parentElement.remove();
  }
  console.log(`UE_DELETE_PROFILE:${name}`);
  addLog('PROFILE', `Deleted ${name}`);
  flash(`◈ PROFILE DELETED: ${name.toUpperCase()}`);
}

function setSlider(id, val) { const el = document.getElementById(id); if (el) el.value = val; }
function setToggle(id, active) {
  const el = document.getElementById(id);
  if (!el) return;
  if (active) el.classList.add('active'); else el.classList.remove('active');
}
function setChatTemplate(index, btn) {
  state.chatTemplate = index;
  const parent = btn.parentElement;
  Array.from(parent.children).forEach(c => {
    c.classList.remove('active');
    c.style.background = 'transparent';
    c.style.border = '1px solid rgba(255,255,255,0.2)';
    c.style.color = '#aaa';
  });
  btn.classList.add('active');
  btn.style.background = 'rgba(0,243,255,0.1)';
  btn.style.border = '1px solid var(--cyan)';
  btn.style.color = 'var(--cyan)';
  markChanged();
}

// ─── CHANGE TRACKING ────────────────────────────────────────────────────
function markChanged() {
  pendingChanges = true;
  const ind = document.getElementById('changesIndicator');
  ind.classList.add('has-changes');
  document.getElementById('changesText').textContent = 'UNSAVED CHANGES';
}
function clearChanged() {
  pendingChanges = false;
  const ind = document.getElementById('changesIndicator');
  ind.classList.remove('has-changes');
  document.getElementById('changesText').textContent = 'NO PENDING CHANGES';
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

window.updateFromUE = function(jsonData) {
  try {
    const d = JSON.parse(jsonData);
    
    // Sampling & Params
    if (d.temp !== undefined) { state.temp = parseFloat(d.temp); setSlider('tempSlider', state.temp); document.getElementById('tempReadout').textContent = state.temp.toFixed(2); }
    if (d.topP !== undefined) { state.topP = parseFloat(d.topP); setSlider('topPSlider', state.topP); document.getElementById('topPVal').textContent = state.topP.toFixed(2); }
    if (d.minP !== undefined) { state.minP = parseFloat(d.minP); setSlider('minPSlider', state.minP); document.getElementById('minPVal').textContent = state.minP.toFixed(2); }
    if (d.topK !== undefined) { state.topK = parseInt(d.topK); setSlider('topKSlider', state.topK); document.getElementById('topKVal').textContent = state.topK; }
    if (d.maxTok !== undefined) { state.maxTok = parseInt(d.maxTok); setSlider('maxTokSlider', state.maxTok); document.getElementById('maxTokVal').textContent = state.maxTok; }
    if (d.repPen !== undefined) { state.repPen = parseFloat(d.repPen); setSlider('repPenSlider', state.repPen); document.getElementById('repPenVal').textContent = state.repPen.toFixed(2); }
    if (d.freqPen !== undefined) { state.freqPen = parseFloat(d.freqPen); setSlider('freqPenSlider', state.freqPen); document.getElementById('freqPenVal').textContent = state.freqPen.toFixed(2); }
    if (d.presPen !== undefined) { state.presPen = parseFloat(d.presPen); setSlider('presPenSlider', state.presPen); document.getElementById('presPenVal').textContent = state.presPen.toFixed(2); }
    if (d.ctx !== undefined) { state.ctx = parseInt(d.ctx); setSlider('ctxSlider', state.ctx); document.getElementById('ctxVal').textContent = state.ctx; }
    if (d.maxHist !== undefined) { state.maxHist = parseInt(d.maxHist); setSlider('maxHistSlider', state.maxHist); document.getElementById('maxHistVal').textContent = state.maxHist; }
    
    // Core & Templates
    if (d.envCtx !== undefined) { state.envCtx = d.envCtx; if (document.getElementById('envCtx')) document.getElementById('envCtx').value = d.envCtx; }
    if (d.idTpl !== undefined) { state.idTpl = d.idTpl; if (document.getElementById('idTpl')) document.getElementById('idTpl').value = d.idTpl; }
    if (d.toolTpl !== undefined) { state.toolTpl = d.toolTpl; if (document.getElementById('toolTpl')) document.getElementById('toolTpl').value = d.toolTpl; }
    if (d.envTpl !== undefined) { state.envTpl = d.envTpl; if (document.getElementById('envTpl')) document.getElementById('envTpl').value = d.envTpl; }
    if (d.prompt !== undefined) { state.prompt = d.prompt; if (document.getElementById('sysPrompt')) document.getElementById('sysPrompt').value = d.prompt; }
    if (d.aiName !== undefined) document.getElementById('ai-name').value = d.aiName;
    if (d.userName !== undefined) document.getElementById('user-name').value = d.userName;
    
    if (d.chatTemplate !== undefined) {
      state.chatTemplate = parseInt(d.chatTemplate);
      const btns = document.getElementById('chatTemplateGroup')?.children;
      if (btns) {
        for (let i = 0; i < btns.length; i++) {
          let val = parseInt(btns[i].getAttribute('data-val') || i);
          if (val === state.chatTemplate) setChatTemplate(val, btns[i]);
        }
      }
    }
    syncPromptCounter();
    
    // Toggles
    if (d.bStreamTokens !== undefined) setToggle('streamToggle', d.bStreamTokens);
    if (d.bEnableTools !== undefined) setToggle('toolsToggle', d.bEnableTools);
    if (d.bRequestEmotionTags !== undefined) setToggle('emotionToggle', d.bRequestEmotionTags);
    if (d.bEnableKnowledge !== undefined) setToggle('knowledgeToggle', d.bEnableKnowledge);
    if (d.vision !== undefined) setToggle('visionToggle', d.vision);
    if (d.stt !== undefined) setToggle('sttToggle', d.stt);
    if (d.dynamicVram !== undefined) {
      state.dynamicVram = !!d.dynamicVram;
      setToggle('dynamicVramToggle', state.dynamicVram);
    }
    if (d.idleTimeoutMinutes !== undefined) {
      state.idleTimeoutMinutes = parseInt(d.idleTimeoutMinutes) || 5;
      setSlider('idleTimeoutSlider', state.idleTimeoutMinutes);
      const idleVal = document.getElementById('idleTimeoutVal');
      if (idleVal) idleVal.textContent = state.idleTimeoutMinutes + 'm';
    }
    if (d.gpuLayers !== undefined) {
      state.gpuLayers = parseInt(d.gpuLayers);
      if (isNaN(state.gpuLayers)) state.gpuLayers = 99;
      setSlider('gpuLayersSlider', state.gpuLayers);
      const gpuVal = document.getElementById('gpuLayersVal');
      if (gpuVal) gpuVal.textContent = state.gpuLayers >= 99 ? '99 (ALL)' : (state.gpuLayers === 0 ? '0 (CPU)' : state.gpuLayers);
    }
    if (d.offloadedLayers !== undefined) {
      const activeLayersEl = document.getElementById('activeGpuLayers');
      if (activeLayersEl) activeLayersEl.textContent = d.offloadedLayers || 'Compute • Auto';
    }
    if (d.fps) document.getElementById('teleFPS').textContent = d.fps;
    if (d.ram) document.getElementById('teleVRAM').textContent = parseFloat(d.ram).toFixed(1) + 'G';

    // Render Custom Profiles
    if (d.customProfiles && Array.isArray(d.customProfiles)) {
      renderCustomProfiles(d.customProfiles, d.activeProfileName || '');
    }

    if (d.models && Array.isArray(d.models)) {
      const optionsContainer = document.getElementById('modelOptions');
      const selectBtn = document.getElementById('modelSelectBtn');
      if (optionsContainer && selectBtn) {
        blockUIUpdates = true;
        optionsContainer.innerHTML = '';
        addLog('SYS', `Models found: ${d.models.length}. Active: '${d.activeModel}'`, 'info');
        if (d.models.length === 0) {
          selectBtn.textContent = "No downloaded models found.";
          currentSelectedModelPath = "";
        } else {
          let foundActive = false;
          const normalizePath = (p) => p ? p.replace(/\\/g, '/').toLowerCase() : "";
          const activeNorm = normalizePath(d.activeModel);
          
          d.models.forEach(model => {
            const opt = document.createElement('div');
            const displayName = model.name || (model.path ? model.path.split(/[\/\\]/).pop() : "Unknown Model");
            opt.textContent = displayName;
            opt.onclick = function() {
              selectBtn.textContent = displayName;
              currentSelectedModelPath = model.path;
              toggleDropdown();
              onModelChange(model.path);
            };
            if (activeNorm && (activeNorm === normalizePath(model.path) || activeNorm.endsWith(normalizePath(model.path).split('/').pop()))) {
              selectBtn.textContent = displayName;
              currentSelectedModelPath = model.path;
              foundActive = true;
            }
            optionsContainer.appendChild(opt);
          });
          if (!foundActive && d.models.length > 0) {
            selectBtn.textContent = d.models[0].name || d.models[0].path.split(/[\/\\]/).pop();
            currentSelectedModelPath = d.models[0].path;
          }
        }
        
        const coreBadge = document.getElementById('modelCoreBadge');
        const desc = document.getElementById('activeModelDesc');
        const btn = document.getElementById('btnLoadModel');
        const unloadBtn = document.getElementById('btnUnloadModel');

        if (d.activeModel && d.activeModel.trim() !== "") {
          if (coreBadge) {
            coreBadge.textContent = '⚡ ONLINE (VRAM)';
            coreBadge.style.color = 'var(--cyan)';
            coreBadge.style.borderColor = 'var(--cyan)';
          }
          if (desc) desc.textContent = 'Active: ' + (d.activeModel.split(/[\/\\]/).pop());
          if (btn) {
            btn.innerHTML = '⚡ RELOAD';
            btn.disabled = false;
          }
          if (unloadBtn) unloadBtn.style.display = 'inline-block';
        } else {
          if (coreBadge) {
            coreBadge.textContent = 'OFFLINE';
            coreBadge.style.color = 'var(--pink)';
            coreBadge.style.borderColor = 'var(--pink)';
          }
          if (desc) desc.textContent = currentSelectedModelPath ? 'Selected: ' + (currentSelectedModelPath.split(/[\/\\]/).pop()) : 'No model active in VRAM';
          if (btn) {
            btn.innerHTML = '⚡ LOAD';
            btn.disabled = false;
          }
          if (unloadBtn) unloadBtn.style.display = 'none';
        }
        
        blockUIUpdates = false;
      }
    }
    if (d.exports && Array.isArray(d.exports)) {
      const exportContainer = document.getElementById('historyExportList');
      if (exportContainer) {
        exportContainer.innerHTML = '';
        if (d.exports.length === 0) {
          const emptyMsg = document.createElement('div');
          emptyMsg.style.padding = "10px";
          emptyMsg.style.color = "var(--text-dim)";
          emptyMsg.textContent = "No exported history found.";
          exportContainer.appendChild(emptyMsg);
        } else {
          d.exports.forEach(expName => {
            const div = document.createElement('div');
            div.className = 'profile-item';
            div.innerHTML = `
              <div class="profile-dot"></div>
              <div class="profile-info" style="flex:1;">
                <span class="profile-name">${expName}</span>
                <span class="profile-meta">Exported JSON</span>
              </div>
              <button onclick="importHistory('${expName}', event)" style="background:transparent; border:1px solid var(--cyan); color:var(--cyan); cursor:pointer; padding:2px 8px; border-radius:4px; font-family:monospace;">IMPORT</button>
            `;
            exportContainer.appendChild(div);
          });
        }
      }
    }

    addLog('SYNC', 'State synced from SpectraGravity Core');
    flash('◈ STATE SYNCED FROM CORE');
    clearChanged();
  } catch (e) {
    addLog('ERROR', `updateFromUE parse failed: ${e.message}`, 'err');
  }
};

// ─── UE BRIDGE: JS → C++ ───────────────────────────────────────────────
function commitChanges() {
  const settings = {
    aiName: document.getElementById('ai-name').value,
    userName: document.getElementById('user-name').value,
    prompt: document.getElementById('sysPrompt').value,
    modelPath: currentSelectedModelPath,
    temp: state.temp, 
    envCtx: state.envCtx, idTpl: state.idTpl, toolTpl: state.toolTpl, envTpl: state.envTpl,
    chatTemplate: state.chatTemplate,
    topP: state.topP, minP: state.minP,
    topK: Math.round(state.topK), maxTok: Math.round(state.maxTok),
    repPen: state.repPen, freqPen: state.freqPen, presPen: state.presPen,
    ctx: Math.round(state.ctx), maxHist: Math.round(state.maxHist),
    seed: state.seed, vision: state.vision, stt: state.stt,
    bStreamTokens: state.bStreamTokens, bEnableTools: state.bEnableTools,
    bRequestEmotionTags: state.bRequestEmotionTags, bEnableKnowledge: state.bEnableKnowledge,
    activeProfileName: state.activeProfileName, gpuLayers: state.gpuLayers, dynamicVram: state.dynamicVram, idleTimeoutMinutes: state.idleTimeoutMinutes
  };
  console.log(`UE_COMMIT_CHANGES:${JSON.stringify(settings)}`);
  addLog('COMMIT', 'Settings committed to SpectraGravity Core');
  flash('◈ SETTINGS COMMITTED');
  clearChanged();

  const btn = document.getElementById('commitBtn');
  btn.style.background = 'rgba(0,255,136,0.12)';
  btn.style.borderColor = 'var(--green)';
  btn.style.color = 'var(--green)';
  setTimeout(() => { btn.style.background=''; btn.style.borderColor=''; btn.style.color=''; }, 1200);
}

function testPing() {
  console.log('UE_PING:spectra_ui_ready');
  addLog('PING', 'Sent ping to SpectraGravity Core');
  flash('◈ PING SENT TO CORE');
}

function resetToDefaults() {
  const d = {
    temp:0.72, topP:0.90, minP:0.05, topK:40, maxTok:512, repPen:1.10,
    freqPen:0, presPen:0, ctx:4096, maxHist:10,
    vision:false, stt:true, seed:null,
    chatTemplate: 7,
    bStreamTokens:true, bEnableTools:true, bRequestEmotionTags:true, bEnableKnowledge:true,
    envCtx:'', idTpl:'You are Spectra, an advanced AI assistant inside the Spectra Suite.', toolTpl:'', envTpl:'', prompt: ''
  };
  Object.assign(state, d);
  setSlider('tempSlider', d.temp);
  document.getElementById('tempReadout').textContent = d.temp.toFixed(2);
  setSlider('topPSlider', d.topP);   document.getElementById('topPVal').textContent = d.topP.toFixed(2);
  setSlider('minPSlider', d.minP);   document.getElementById('minPVal').textContent = d.minP.toFixed(2);
  setSlider('topKSlider', d.topK);   document.getElementById('topKVal').textContent = d.topK;
  setSlider('maxTokSlider', d.maxTok); document.getElementById('maxTokVal').textContent = d.maxTok;
  setSlider('repPenSlider', d.repPen); document.getElementById('repPenVal').textContent = d.repPen.toFixed(2);
  setSlider('freqPenSlider', d.freqPen); document.getElementById('freqPenVal').textContent = d.freqPen.toFixed(2);
  setSlider('presPenSlider', d.presPen); document.getElementById('presPenVal').textContent = d.presPen.toFixed(2);
  setSlider('ctxSlider', d.ctx);     document.getElementById('ctxVal').textContent = d.ctx;
  setSlider('maxHistSlider', d.maxHist); document.getElementById('maxHistVal').textContent = d.maxHist;
  if (document.getElementById('envCtx')) document.getElementById('envCtx').value = '';
  if (document.getElementById('idTpl')) document.getElementById('idTpl').value = '';
  if (document.getElementById('toolTpl')) document.getElementById('toolTpl').value = '';
  if (document.getElementById('envTpl')) document.getElementById('envTpl').value = '';
  if (document.getElementById('sysPrompt')) document.getElementById('sysPrompt').value = '';
  const btns = document.getElementById('chatTemplateGroup')?.children;
  if (btns && btns.length > 0) setChatTemplate(7, btns[0]);
  syncPromptCounter();
  setToggle('visionToggle', false);
  setToggle('sttToggle', true);
  setToggle('streamToggle', true);
  setToggle('toolsToggle', true);
  setToggle('emotionToggle', true);
  setToggle('knowledgeToggle', true);
  flash('◈ RESET TO DEFAULTS');
  addLog('SYS', 'Settings reset to defaults');
  markChanged();
}

function disconnectUE() {
  console.log('UE_DISCONNECT:spectra_ui');
  document.getElementById('statusLabel').textContent = 'ARCHITECT LINK OFFLINE';
  document.querySelector('.status-pill').classList.remove('active');
  document.querySelector('.status-dot').style.background = 'var(--pink)';
  document.querySelector('.status-dot').style.boxShadow = '0 0 8px var(--pink)';
  addLog('BRIDGE', 'UE disconnect requested', 'warn');
  flash('◈ DISCONNECT SIGNAL SENT');
}

// ─── TELEMETRY (Removed Fake Simulation) ────────────────────────────────
// Telemetry is now driven entirely by real data from updateFromUE.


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
  console.log('UE_CLOSE_WIDGET:spectra_ui');
  addLog('SYS', 'Close widget requested', 'warn');
  flash('◈ CLOSING NEURAL INTERFACE...');
}
