// ═══ SPECTRA MODEL MANAGER — script.js ═══════════════════════════════

const presets = {
  llms: [
    { name: "Llama 3 8B Instruct", file: "llama-3-8b-instruct.Q4_K_M.gguf", size: "4.92 GB", url: "https://huggingface.co/lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF/resolve/main/Meta-Llama-3-8B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3.2 3B (Low Memory)", file: "llama3.2-3b.gguf", size: "1.95 GB", url: "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf" },
    { name: "Phi-3 Mini 4K", file: "phi-3-mini-4k-instruct-q4.gguf", size: "2.39 GB", url: "https://huggingface.co/microsoft/Phi-3-mini-4k-instruct-gguf/resolve/main/Phi-3-mini-4k-instruct-q4.gguf" },
    { name: "Qwen 2.5 7B", file: "qwen2.5-7b-instruct-q4_k_m.gguf", size: "4.45 GB", url: "https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/resolve/main/qwen2.5-7b-instruct-q4_k_m.gguf" },
    { name: "Gemma 4 (Q8)", file: "google_gemma-4-E2B-it-Q8_0.gguf", size: "4.63 GB", url: "https://huggingface.co/bartowski/gemma-4-E2B-it-GGUF/resolve/main/google_gemma-4-E2B-it-Q8_0.gguf" },
    { name: "Qwen 2 Audio 7B", file: "Qwen2-Audio-7B-Instruct.Q4_K_M.gguf", size: "4.5 GB", url: "https://huggingface.co/Qwen/Qwen2-Audio-7B-Instruct-GGUF/resolve/main/Qwen2-Audio-7B-Instruct.Q4_K_M.gguf" },
    { name: "Llama 3.1 8B Instruct", file: "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf", size: "4.92 GB", url: "https://huggingface.co/bartowski/Meta-Llama-3.1-8B-Instruct-GGUF/resolve/main/Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3.2 1B Instruct", file: "Llama-3.2-1B-Instruct-Q4_K_M.gguf", size: "0.9 GB", url: "https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf" },
    { name: "DeepSeek R1 Qwen 7B", file: "DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf", size: "4.7 GB", url: "https://huggingface.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF/resolve/main/DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf" },
    { name: "Phi-3.5 Mini Instruct", file: "Phi-3.5-mini-instruct-Q4_K_M.gguf", size: "2.4 GB", url: "https://huggingface.co/bartowski/Phi-3.5-mini-instruct-GGUF/resolve/main/Phi-3.5-mini-instruct-Q4_K_M.gguf" },
    { name: "Qwen 2.5 14B Instruct (Q6_K)", file: "Qwen2.5-14B-Instruct-Q6_K.gguf", size: "12.1 GB", url: "https://huggingface.co/bartowski/Qwen2.5-14B-Instruct-GGUF/resolve/main/Qwen2.5-14B-Instruct-Q6_K.gguf" },
    { name: "Qwen 2.5 32B Instruct (Q4_K)", file: "Qwen2.5-32B-Instruct-Q4_K_M.gguf", size: "19.9 GB", url: "https://huggingface.co/bartowski/Qwen2.5-32B-Instruct-GGUF/resolve/main/Qwen2.5-32B-Instruct-Q4_K_M.gguf" },
    { name: "Command-R 35B (Q4_K_M)", file: "c4ai-command-r-v01-Q4_K_M.gguf", size: "21.5 GB", url: "https://huggingface.co/bartowski/c4ai-command-r-v01-GGUF/resolve/main/c4ai-command-r-v01-Q4_K_M.gguf" }
  ],
  modules: [
    { name: "Gemma 4 Vision Proj", file: "google_gemma-4-E2B-it-f16-mmproj.gguf", size: "800 MB", url: "https://huggingface.co/bartowski/gemma-4-E2B-it-GGUF/resolve/main/google_gemma-4-E2B-it-f16-mmproj.gguf" },
    { name: "Qwen 2 Audio Proj", file: "Qwen2-Audio-7B-Instruct.mmproj-f16.gguf", size: "800 MB", url: "https://huggingface.co/Qwen/Qwen2-Audio-7B-Instruct-GGUF/resolve/main/Qwen2-Audio-7B-Instruct.mmproj-f16.gguf" },
    { name: "Llama 3.2 11B Vision", file: "Llama-3.2-11B-Vision-Instruct-mmproj-f16.gguf", size: "900 MB", url: "https://huggingface.co/bartowski/Llama-3.2-11B-Vision-Instruct-GGUF/resolve/main/Llama-3.2-11B-Vision-Instruct-mmproj-f16.gguf" }
  ]
};

let localModels = [];
let activeDownloads = {};

// ─── BOOT SEQUENCE ──────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  initBootCanvas();
  const fill = document.getElementById('bootBarFill');
  const overlay = document.getElementById('bootOverlay');
  const mainUI = document.getElementById('mainUI');
  const bootStatus = document.getElementById('bootStatus');

  setTimeout(() => { fill.style.width = '100%'; }, 400);
  setTimeout(() => { if(bootStatus) bootStatus.textContent = 'NEURAL REGISTRY VERIFIED'; }, 1600);
  setTimeout(() => {
    overlay.style.opacity = '0';
    mainUI.classList.remove('hidden');
    setTimeout(() => {
      overlay.remove();
      // initUI(); // initUI is already called below
      // initBootCanvas(); // DISABLE CANVAS TO CHECK FOR LEAKS
      initUI();
      // Communicate with Unreal
      if (window.ue && window.ue.ue_mcp) {
        window.ue.ue_mcp.ready();
      } else {
        console.log("UE_READY"); // Fallback
      }
    }, 600);
  }, 2400);
});

// ─── INIT UI ────────────────────────────────────────────────────────────
function initUI() {
  updateClock();
  setInterval(updateClock, 1000);
  renderPresets();
  addLog('SYS', 'Model Manager UI initialized');
  addLog('BRIDGE', 'Awaiting UE commands...');
}

// ─── CLOCK ──────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  document.getElementById('sysClock').textContent =
    `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

// ─── RENDER LISTS ───────────────────────────────────────────────────────
function renderPresets() {
  const renderList = (items, elementId) => {
    const list = document.getElementById(elementId);
    if (!list) return;
    list.innerHTML = '';
    
    items.forEach(p => {
      const isDownloaded = localModels.some(m => m.file === p.file);
      
      const div = document.createElement('div');
      div.className = 'model-item';
      div.innerHTML = `
        <div class="model-info">
          <span class="model-name">${p.name}</span>
          <span class="model-meta">FILE: ${p.file} | SIZE: ${p.size}</span>
        </div>
        <div class="model-actions">
          ${isDownloaded 
            ? `<span class="model-meta" style="color:var(--green)">✓ INSTALLED</span>`
            : `<button class="btn-small primary" onclick="startPresetDownload('${p.url}', '${p.file}')">DOWNLOAD</button>`
          }
        </div>
      `;
      list.appendChild(div);
    });
  };

  renderList(presets.llms, 'presetModelsList');
  renderList(presets.modules, 'moduleModelsList');
}

let activeModelPath = "";
let standbyModelPath = "";
let isStandbyState = false;
let hostCudaAvailable = true;
let selectedComputeMode = "Auto";

function matchesModelPath(cleanPath, fileName, targetPath) {
  if (!targetPath) return false;
  const targetLower = targetPath.toLowerCase();
  return cleanPath.toLowerCase().endsWith(targetLower) || targetLower.endsWith((fileName || '').toLowerCase());
}

function renderLocalModels() {
  const list = document.getElementById('localModelsList');
  list.innerHTML = '';
  
  if (localModels.length === 0) {
    list.innerHTML = '<div class="empty-state">NO LOCAL MODELS FOUND</div>';
    return;
  }
  
  localModels.forEach(m => {
    const div = document.createElement('div');
    div.className = 'model-item';
    const cleanPath = (m.path || m.file || '').replace(/\\/g, '/');
    const isActive = matchesModelPath(cleanPath, m.file, activeModelPath);
    const isStandby = !isActive && isStandbyState && matchesModelPath(cleanPath, m.file, standbyModelPath);

    let stateControls = `<button class="btn-small primary" onclick="loadModel('${cleanPath}')">⚡ LOAD</button>`;
    if (isActive) {
      stateControls = `<span class="model-meta" style="color:var(--cyan); font-weight:bold; padding:4px 8px; border:1px solid var(--cyan); border-radius:4px;">⚡ ACTIVE CORE</span>`;
    } else if (isStandby) {
      stateControls = `<span class="model-meta" style="color:#f59e0b; font-weight:bold; padding:4px 8px; border:1px solid #f59e0b; border-radius:4px;">⏸ STANDBY</span> <button class="btn-small primary" onclick="loadModel('${cleanPath}')">⚡ WAKE</button>`;
    }

    div.innerHTML = `
      <div class="model-info">
        <span class="model-name">${m.file}</span>
        <span class="model-meta">SIZE: ${m.size} | PATH: ${m.path || '/LLM/'}</span>
      </div>
      <div class="model-actions" style="gap: 8px;">
        ${stateControls}
        <button class="btn-small secondary" onclick="editModel('${m.file}')">✏️ EDIT</button>
        <button class="btn-small danger" onclick="deleteModel('${m.file}')">DELETE</button>
      </div>
    `;
    list.appendChild(div);
  });
}

function onComputeModeChanged(mode) {
  selectedComputeMode = mode || "Auto";
  updateComputeBadge();
  console.log(`UE_SET_COMPUTE_MODE:${selectedComputeMode}`);
  const targetDesc = (selectedComputeMode === "Cpu" || !hostCudaAvailable) ? "SYSTEM RAM (CPU)" : "GPU VRAM (CUDA)";
  addLog('SYS', `Memory target set to ${selectedComputeMode} (${targetDesc})`);
}

function updateComputeBadge() {
  const badge = document.getElementById('computeBadge');
  const sel = document.getElementById('computeModeSelect');
  if (sel && sel.value !== selectedComputeMode) {
    sel.value = selectedComputeMode;
  }
  if (!badge) return;
  if (selectedComputeMode === 'Cpu' || !hostCudaAvailable) {
    badge.textContent = hostCudaAvailable ? 'CPU RAM (FORCED)' : 'CPU RAM (NO CUDA GPU)';
  } else {
    badge.textContent = selectedComputeMode === 'Gpu' ? 'GPU VRAM (CUDA)' : 'AUTO (CUDA GPU)';
  }
}

function loadModel(path) {
  const useCpu = (selectedComputeMode === 'Cpu' || !hostCudaAvailable);
  const targetText = useCpu ? 'SYSTEM RAM (CPU)' : 'GPU VRAM';
  console.log(`UE_LOAD_MODEL:${selectedComputeMode}|${path}`);
  addLog('SYS', `Requesting model load (${targetText}): ${path}`);
  flash(`⚡ LOADING MODEL INTO ${targetText}...`);
}

function editModel(filename) {
  console.log(`UE_EDIT_MODEL:${filename}`);
  addLog('SYS', `Requested editor for: ${filename}`);
  flash(`◈ LAUNCHING EDITOR: ${filename}`);
}

// ─── ACTIONS ────────────────────────────────────────────────────────────
function startPresetDownload(url, filename) {
  startDownload(url, filename);
}

function startCustomDownload() {
  const url = document.getElementById('customUrl').value.trim();
  const filename = document.getElementById('customFilename').value.trim();
  
  if (!url) {
    flash('◈ ERROR: NO URL PROVIDED');
    return;
  }
  
  startDownload(url, filename || 'custom_model.gguf');
  
  // Clear inputs
  document.getElementById('customUrl').value = '';
  document.getElementById('customFilename').value = '';
}

function startDownload(url, filename) {
  if (activeDownloads[filename]) {
    flash('◈ ALREADY DOWNLOADING: ' + filename);
    return;
  }
  
  activeDownloads[filename] = { progress: 0, speed: '0 MB/s' };
  
  if (window.ue && window.ue.ue_mcp) {
    window.ue.ue_mcp.requestdownload(url, filename);
    startPolling(); // Start pulling data
  } else {
    console.log(`UE_DOWNLOAD_MODEL:${url}|${filename}`);
  }
  addLog('DOWNLOAD', `Initiated: ${filename}`);
  flash(`◈ INITIATING DOWNLOAD: ${filename}`);
  
  renderActiveDownloads();
}

function deleteModel(filename) {
  if (confirm(`Delete neural core ${filename}? This cannot be undone.`)) {
    console.log(`UE_DELETE_MODEL:${filename}`);
    addLog('DELETE', `Requested deletion: ${filename}`, 'warn');
    flash(`◈ DELETING: ${filename}`);
  }
}

function rescanModels() {
  if (window.ue && window.ue.ue_mcp) {
    window.ue.ue_mcp.ready(); // Rescan is just a ready signal
  } else {
    console.log('UE_SCAN_MODELS');
  }
  addLog('SYS', 'Requested storage rescan');
  flash('◈ SCANNING STORAGE');
}

function refreshPresets() {
  renderPresets();
  flash('◈ PRESETS REFRESHED');
}

// ─── ACTIVE DOWNLOADS RENDER ────────────────────────────────────────────
function renderActiveDownloads() {
  const container = document.getElementById('activeDownloads');
  const dot = document.getElementById('transferDot');
  const emptyState = document.getElementById('noDownloadsState');
  
  const keys = Object.keys(activeDownloads);
  
  if (keys.length === 0) {
    if (emptyState) emptyState.style.display = 'block';
    dot.style.display = 'none';
    
    // Clear dynamic elements
    Array.from(container.children).forEach(child => {
      if (child.id !== 'noDownloadsState') child.remove();
    });
    return;
  }
  
  if (emptyState) emptyState.style.display = 'none';
  dot.style.display = 'block';
  
  // Create or update items
  keys.forEach(filename => {
    const data = activeDownloads[filename];
    let dlItem = document.getElementById(`dl-${filename}`);
    
    if (!dlItem) {
      dlItem = document.createElement('div');
      dlItem.id = `dl-${filename}`;
      dlItem.className = 'download-item';
      dlItem.innerHTML = `
        <div class="dl-header">
          <span class="dl-name">${filename}</span>
          <span class="dl-percent" id="pct-${filename}">0.0%</span>
        </div>
        <div class="dl-progress-bar">
          <div class="dl-progress-fill" id="fill-${filename}" style="width: 0%"></div>
        </div>
        <div class="dl-meta">
          <span id="speed-${filename}">SPEED: 0 MB/s</span>
          <span>STATUS: DOWNLOADING</span>
        </div>
      `;
      container.appendChild(dlItem);
    }
    
    // Efficiently update only the changing values
    const pctEl = document.getElementById(`pct-${filename}`);
    const fillEl = document.getElementById(`fill-${filename}`);
    const speedEl = document.getElementById(`speed-${filename}`);
    
    if (pctEl) pctEl.textContent = `${data.progress.toFixed(1)}%`;
    if (fillEl) fillEl.style.width = `${data.progress}%`;
    if (speedEl) speedEl.textContent = `SPEED: ${data.speed}`;
  });
}

let pollInterval = null;

function startPolling() {
  if (pollInterval) return;
  pollInterval = setInterval(async () => {
    if (window.ue && window.ue.ue_mcp && window.ue.ue_mcp.getdownloadstate) {
      try {
        const state = await window.ue.ue_mcp.getdownloadstate();
        if (state && state !== "") {
          window.updateFromUE(state);
        }
      } catch (e) {}
    }
  }, 100);
}

function stopPolling() {
  clearInterval(pollInterval);
  pollInterval = null;
}

// ─── UE BRIDGE: C++ → JS ───────────────────────────────────────────────
window.updateFromUEBase64 = function(base64) {
  // Legacy support, but we prefer pulling via startPolling()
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
    
    activeModelPath = d.activeModel || "";
    isStandbyState = !!d.isStandby;
    standbyModelPath = d.standbyModel || "";
    if (typeof d.cudaAvailable === 'boolean') {
      hostCudaAvailable = d.cudaAvailable;
    }
    if (d.computeMode) {
      selectedComputeMode = d.computeMode;
    }
    updateComputeBadge();
    if (d.lastError) {
      addLog('ERROR', d.lastError, 'err');
    }

    // Update local models list
    if (d.localModels) {
      localModels = d.localModels; // Array of { file: "...", size: "..." }
      renderLocalModels();
      renderPresets(); // Update preset buttons if they are now downloaded
      addLog('SYS', 'Local models registry updated');
    } else if (typeof d.activeModel !== 'undefined' || typeof d.isStandby !== 'undefined') {
      renderLocalModels();
    }
    
    // Update download progress
    if (d.downloads) {
      // d.downloads is an array of { file: "...", progress: 45.2, speed: "12.5 MB/s", status: "downloading|complete|error" }
      d.downloads.forEach(dl => {
        if (dl.status === 'complete') {
          delete activeDownloads[dl.file];
          addLog('DOWNLOAD', `Complete: ${dl.file}`, 'ok');
          flash(`◈ DOWNLOAD COMPLETE: ${dl.file}`);
          rescanModels(); // Automatically rescan after download
        } else if (dl.status === 'error') {
          delete activeDownloads[dl.file];
          const errDetail = dl.error ? `: ${dl.error}` : '';
          addLog('ERROR', `Download failed: ${dl.file}${errDetail}`, 'err');
          flash(`◈ ERROR: ${dl.error || dl.file}`);
        } else {
          activeDownloads[dl.file] = { progress: dl.progress, speed: dl.speed };
        }
      });
      renderActiveDownloads();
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
  console.log('UE_CLOSE_WIDGET:spectra_model_manager');
  addLog('SYS', 'Close widget requested', 'warn');
  flash('◈ CLOSING MODEL MANAGER...');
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
