// ═══ SPECTRA MODEL MANAGER — script.js ═══════════════════════════════

const presets = {
  llms: [
    // ── ULTRA-LIGHT / CPU & LOW-RAM LAPTOPS (0.37 – 2.33 GB) ──────────
    { name: "Qwen 2.5 0.5B Instruct", file: "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf", size: "0.37 GB", tier: "light", tierLabel: "CPU / 2 GB", url: "https://huggingface.co/bartowski/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/Qwen2.5-0.5B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3.2 1B Instruct", file: "Llama-3.2-1B-Instruct-Q4_K_M.gguf", size: "0.75 GB", tier: "light", tierLabel: "CPU / 2 GB", url: "https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf" },
    { name: "Qwen 2.5 1.5B Instruct", file: "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf", size: "0.92 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/Qwen2.5-1.5B-Instruct-Q4_K_M.gguf" },
    { name: "Qwen 3 1.7B", file: "Qwen_Qwen3-1.7B-Q4_K_M.gguf", size: "1.19 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/bartowski/Qwen_Qwen3-1.7B-GGUF/resolve/main/Qwen_Qwen3-1.7B-Q4_K_M.gguf" },
    { name: "Qwen 2.5 3B Instruct", file: "Qwen2.5-3B-Instruct-Q4_K_M.gguf", size: "1.80 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/bartowski/Qwen2.5-3B-Instruct-GGUF/resolve/main/Qwen2.5-3B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3.2 3B (Low Memory)", file: "llama3.2-3b.gguf", size: "1.88 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf" },
    { name: "Phi-3 Mini 4K", file: "phi-3-mini-4k-instruct-q4.gguf", size: "2.23 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/microsoft/Phi-3-mini-4k-instruct-gguf/resolve/main/Phi-3-mini-4k-instruct-q4.gguf" },
    { name: "Phi-3.5 Mini Instruct", file: "Phi-3.5-mini-instruct-Q4_K_M.gguf", size: "2.23 GB", tier: "light", tierLabel: "CPU / 4 GB", url: "https://huggingface.co/bartowski/Phi-3.5-mini-instruct-GGUF/resolve/main/Phi-3.5-mini-instruct-Q4_K_M.gguf" },
    { name: "Gemma 3 4B Instruct", file: "google_gemma-3-4b-it-Q4_K_M.gguf", size: "2.32 GB", tier: "light", tierLabel: "CPU / 6 GB", url: "https://huggingface.co/bartowski/google_gemma-3-4b-it-GGUF/resolve/main/google_gemma-3-4b-it-Q4_K_M.gguf" },
    { name: "Qwen 3 4B", file: "Qwen_Qwen3-4B-Q4_K_M.gguf", size: "2.33 GB", tier: "light", tierLabel: "CPU / 6 GB", url: "https://huggingface.co/bartowski/Qwen_Qwen3-4B-GGUF/resolve/main/Qwen_Qwen3-4B-Q4_K_M.gguf" },

    // ── MID-RANGE / 8 GB GPU SWEET SPOT (4.36 – 5.03 GB) ──────────────
    { name: "Qwen 2.5 7B Instruct", file: "Qwen2.5-7B-Instruct-Q4_K_M.gguf", size: "4.36 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/main/Qwen2.5-7B-Instruct-Q4_K_M.gguf" },
    { name: "Qwen 2.5 Coder 7B Instruct", file: "Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf", size: "4.36 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf" },
    { name: "DeepSeek R1 Qwen 7B", file: "DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf", size: "4.36 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF/resolve/main/DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf" },
    { name: "Qwen 2 Audio 7B", file: "Qwen2-Audio-7B-Instruct-Q4_K_M.gguf", size: "4.57 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/second-state/Qwen2-Audio-7B-Instruct-GGUF/resolve/main/Qwen2-Audio-7B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3.1 8B Instruct", file: "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf", size: "4.58 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/Meta-Llama-3.1-8B-Instruct-GGUF/resolve/main/Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf" },
    { name: "Llama 3 8B Instruct", file: "llama-3-8b-instruct.Q4_K_M.gguf", size: "4.58 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF/resolve/main/Meta-Llama-3-8B-Instruct-Q4_K_M.gguf" },
    { name: "Gemma 4 E2B (Q8_0)", file: "google_gemma-4-E2B-it-Q8_0.gguf", size: "4.63 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/google_gemma-4-E2B-it-GGUF/resolve/main/google_gemma-4-E2B-it-Q8_0.gguf" },
    { name: "Qwen 3 8B", file: "Qwen_Qwen3-8B-Q4_K_M.gguf", size: "4.68 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/Qwen_Qwen3-8B-GGUF/resolve/main/Qwen_Qwen3-8B-Q4_K_M.gguf" },
    { name: "Gemma 4 E4B (Q4_K_M)", file: "google_gemma-4-E4B-it-Q4_K_M.gguf", size: "5.03 GB", tier: "mid", tierLabel: "8 GB GPU", url: "https://huggingface.co/bartowski/google_gemma-4-E4B-it-GGUF/resolve/main/google_gemma-4-E4B-it-Q4_K_M.gguf" },

    // ── HIGH-END / 12–16 GB GPU SWEET SPOT (6.80 – 13.35 GB) ──────────
    { name: "Gemma 3 12B Instruct", file: "google_gemma-3-12b-it-Q4_K_M.gguf", size: "6.80 GB", tier: "high", tierLabel: "12 GB GPU", url: "https://huggingface.co/bartowski/google_gemma-3-12b-it-GGUF/resolve/main/google_gemma-3-12b-it-Q4_K_M.gguf" },
    { name: "Mistral Nemo 12B Instruct", file: "Mistral-Nemo-Instruct-2407-Q4_K_M.gguf", size: "6.96 GB", tier: "high", tierLabel: "12 GB GPU", url: "https://huggingface.co/bartowski/Mistral-Nemo-Instruct-2407-GGUF/resolve/main/Mistral-Nemo-Instruct-2407-Q4_K_M.gguf" },
    { name: "Qwen 2.5 Coder 14B Instruct", file: "Qwen2.5-Coder-14B-Instruct-Q4_K_M.gguf", size: "8.37 GB", tier: "high", tierLabel: "12–16 GB", url: "https://huggingface.co/bartowski/Qwen2.5-Coder-14B-Instruct-GGUF/resolve/main/Qwen2.5-Coder-14B-Instruct-Q4_K_M.gguf" },
    { name: "DeepSeek R1 Qwen 14B", file: "DeepSeek-R1-Distill-Qwen-14B-Q4_K_M.gguf", size: "8.37 GB", tier: "high", tierLabel: "12–16 GB", url: "https://huggingface.co/bartowski/DeepSeek-R1-Distill-Qwen-14B-GGUF/resolve/main/DeepSeek-R1-Distill-Qwen-14B-Q4_K_M.gguf" },
    { name: "Qwen 3 14B", file: "Qwen_Qwen3-14B-Q4_K_M.gguf", size: "8.38 GB", tier: "high", tierLabel: "12–16 GB", url: "https://huggingface.co/bartowski/Qwen_Qwen3-14B-GGUF/resolve/main/Qwen_Qwen3-14B-Q4_K_M.gguf" },
    { name: "Phi-4 14B", file: "phi-4-Q4_K_M.gguf", size: "8.43 GB", tier: "high", tierLabel: "12–16 GB", url: "https://huggingface.co/bartowski/phi-4-GGUF/resolve/main/phi-4-Q4_K_M.gguf" },
    { name: "Qwen 2.5 14B Instruct (Q6_K)", file: "Qwen2.5-14B-Instruct-Q6_K.gguf", size: "11.29 GB", tier: "high", tierLabel: "16 GB GPU", url: "https://huggingface.co/bartowski/Qwen2.5-14B-Instruct-GGUF/resolve/main/Qwen2.5-14B-Instruct-Q6_K.gguf" },
    { name: "Mistral Small 24B Instruct 2501", file: "Mistral-Small-24B-Instruct-2501-Q4_K_M.gguf", size: "13.35 GB", tier: "high", tierLabel: "16 GB GPU", url: "https://huggingface.co/bartowski/Mistral-Small-24B-Instruct-2501-GGUF/resolve/main/Mistral-Small-24B-Instruct-2501-Q4_K_M.gguf" },

    // ── ENTHUSIAST / 24–32 GB GPU OR HIGH-RAM (15.41 – 20.05 GB) ──────
    { name: "Gemma 3 27B Instruct", file: "google_gemma-3-27b-it-Q4_K_M.gguf", size: "15.41 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/google_gemma-3-27b-it-GGUF/resolve/main/google_gemma-3-27b-it-Q4_K_M.gguf" },
    { name: "Gemma 4 26B-A4B MoE", file: "google_gemma-4-26B-A4B-it-Q4_K_M.gguf", size: "15.87 GB", tier: "pro", tierLabel: "24 GB / MoE", url: "https://huggingface.co/bartowski/google_gemma-4-26B-A4B-it-GGUF/resolve/main/google_gemma-4-26B-A4B-it-Q4_K_M.gguf" },
    { name: "Qwen 3 30B-A3B MoE", file: "Qwen_Qwen3-30B-A3B-Q4_K_M.gguf", size: "17.35 GB", tier: "pro", tierLabel: "24 GB / MoE", url: "https://huggingface.co/bartowski/Qwen_Qwen3-30B-A3B-GGUF/resolve/main/Qwen_Qwen3-30B-A3B-Q4_K_M.gguf" },
    { name: "Gemma 4 31B Instruct", file: "google_gemma-4-31B-it-Q4_K_M.gguf", size: "18.25 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/google_gemma-4-31B-it-GGUF/resolve/main/google_gemma-4-31B-it-Q4_K_M.gguf" },
    { name: "Qwen 3 32B", file: "Qwen_Qwen3-32B-Q4_K_M.gguf", size: "18.40 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/Qwen_Qwen3-32B-GGUF/resolve/main/Qwen_Qwen3-32B-Q4_K_M.gguf" },
    { name: "Qwen 2.5 32B Instruct (Q4_K)", file: "Qwen2.5-32B-Instruct-Q4_K_M.gguf", size: "18.49 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/Qwen2.5-32B-Instruct-GGUF/resolve/main/Qwen2.5-32B-Instruct-Q4_K_M.gguf" },
    { name: "Qwen 2.5 Coder 32B Instruct", file: "Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf", size: "18.49 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF/resolve/main/Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf" },
    { name: "DeepSeek R1 Qwen 32B", file: "DeepSeek-R1-Distill-Qwen-32B-Q4_K_M.gguf", size: "18.49 GB", tier: "pro", tierLabel: "24 GB GPU", url: "https://huggingface.co/bartowski/DeepSeek-R1-Distill-Qwen-32B-GGUF/resolve/main/DeepSeek-R1-Distill-Qwen-32B-Q4_K_M.gguf" },
    { name: "Command-R 35B (Q4_K_M)", file: "c4ai-command-r-v01-Q4_K_M.gguf", size: "20.05 GB", tier: "pro", tierLabel: "24–32 GB", url: "https://huggingface.co/bartowski/c4ai-command-r-v01-GGUF/resolve/main/c4ai-command-r-v01-Q4_K_M.gguf" },

    // ── WORKSTATION / 48 GB+ VRAM OR 64 GB+ RAM (35.30 – 44.16 GB) ────
    { name: "Llama 3.3 70B Instruct (IQ4_XS)", file: "Llama-3.3-70B-Instruct-IQ4_XS.gguf", size: "35.30 GB", tier: "ultra", tierLabel: "48 GB+ / 64 GB RAM", url: "https://huggingface.co/bartowski/Llama-3.3-70B-Instruct-GGUF/resolve/main/Llama-3.3-70B-Instruct-IQ4_XS.gguf" },
    { name: "Qwen 2.5 72B Instruct (IQ4_XS)", file: "Qwen2.5-72B-Instruct-IQ4_XS.gguf", size: "36.98 GB", tier: "ultra", tierLabel: "48 GB+ / 64 GB RAM", url: "https://huggingface.co/bartowski/Qwen2.5-72B-Instruct-GGUF/resolve/main/Qwen2.5-72B-Instruct-IQ4_XS.gguf" },
    { name: "Llama 3.3 70B Instruct (Q4_K_M)", file: "Llama-3.3-70B-Instruct-Q4_K_M.gguf", size: "39.60 GB", tier: "ultra", tierLabel: "48 GB+ / 64 GB RAM", url: "https://huggingface.co/bartowski/Llama-3.3-70B-Instruct-GGUF/resolve/main/Llama-3.3-70B-Instruct-Q4_K_M.gguf" },
    { name: "DeepSeek R1 Llama 70B (Q4_K_M)", file: "DeepSeek-R1-Distill-Llama-70B-Q4_K_M.gguf", size: "39.60 GB", tier: "ultra", tierLabel: "48 GB+ / 64 GB RAM", url: "https://huggingface.co/bartowski/DeepSeek-R1-Distill-Llama-70B-GGUF/resolve/main/DeepSeek-R1-Distill-Llama-70B-Q4_K_M.gguf" },
    { name: "Qwen 2.5 72B Instruct (Q4_K_M)", file: "Qwen2.5-72B-Instruct-Q4_K_M.gguf", size: "44.16 GB", tier: "ultra", tierLabel: "64 GB+ VRAM/RAM", url: "https://huggingface.co/bartowski/Qwen2.5-72B-Instruct-GGUF/resolve/main/Qwen2.5-72B-Instruct-Q4_K_M.gguf" }
  ],
  modules: [
    { name: "Gemma 4 E2B Vision Proj", file: "mmproj-google_gemma-4-E2B-it-f16.gguf", size: "940 MB", url: "https://huggingface.co/bartowski/google_gemma-4-E2B-it-GGUF/resolve/main/mmproj-google_gemma-4-E2B-it-f16.gguf" },
    { name: "Gemma 4 E4B Vision Proj", file: "mmproj-google_gemma-4-E4B-it-f16.gguf", size: "944 MB", url: "https://huggingface.co/bartowski/google_gemma-4-E4B-it-GGUF/resolve/main/mmproj-google_gemma-4-E4B-it-f16.gguf" },
    { name: "Gemma 3 4B Vision Proj", file: "mmproj-google_gemma-3-4b-it-f16.gguf", size: "812 MB", url: "https://huggingface.co/bartowski/google_gemma-3-4b-it-GGUF/resolve/main/mmproj-google_gemma-3-4b-it-f16.gguf" },
    { name: "Gemma 3 12B Vision Proj", file: "mmproj-google_gemma-3-12b-it-f16.gguf", size: "815 MB", url: "https://huggingface.co/bartowski/google_gemma-3-12b-it-GGUF/resolve/main/mmproj-google_gemma-3-12b-it-f16.gguf" },
    { name: "Gemma 3 27B Vision Proj", file: "mmproj-google_gemma-3-27b-it-f16.gguf", size: "818 MB", url: "https://huggingface.co/bartowski/google_gemma-3-27b-it-GGUF/resolve/main/mmproj-google_gemma-3-27b-it-f16.gguf" }
  ]
};

let localModels = [];
let activeDownloads = {};
let activeTierFilter = "all";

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
      initUI();
      if (window.ue && window.ue.ue_mcp) {
        window.ue.ue_mcp.ready();
      } else {
        console.log("UE_READY");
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
  addLog('BRIDGE', 'Awaiting core commands...');
}

// ─── CLOCK ──────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  document.getElementById('sysClock').textContent =
    `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

// ─── PRESET FILTERS ─────────────────────────────────────────────────────
function setTierFilter(tier) {
  activeTierFilter = tier || "all";
  document.querySelectorAll('#tierFilters .tier-pill').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tier === activeTierFilter);
  });
  renderPresets();
}

function onPresetFilterChange() {
  renderPresets();
}

// ─── RENDER LISTS ───────────────────────────────────────────────────────
function renderPresets() {
  const query = (document.getElementById('presetSearch')?.value || '').trim().toLowerCase();

  const filteredLlms = presets.llms.filter(p => {
    if (activeTierFilter !== 'all' && p.tier !== activeTierFilter) return false;
    if (!query) return true;
    return (
      p.name.toLowerCase().includes(query) ||
      p.file.toLowerCase().includes(query) ||
      (p.tierLabel && p.tierLabel.toLowerCase().includes(query))
    );
  });

  const badge = document.getElementById('presetCountBadge');
  if (badge) {
    badge.textContent = `(${filteredLlms.length}/${presets.llms.length})`;
  }

  const renderList = (items, elementId) => {
    const list = document.getElementById(elementId);
    if (!list) return;
    list.innerHTML = '';

    if (items.length === 0) {
      list.innerHTML = '<div class="empty-state">NO MATCHING MODELS</div>';
      return;
    }

    items.forEach(p => {
      const isDownloaded = localModels.some(m => (m.file || '').toLowerCase() === p.file.toLowerCase());
      const tierBadgeHtml = p.tierLabel
        ? `<span class="tier-tag tier-${p.tier || 'mid'}">${p.tierLabel}</span>`
        : '';

      const div = document.createElement('div');
      div.className = 'model-item';
      div.innerHTML = `
        <div class="model-info">
          <div class="model-title-row">
            <span class="model-name">${p.name}</span>
            ${tierBadgeHtml}
          </div>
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

  renderList(filteredLlms, 'presetModelsList');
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
    startPolling();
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
    window.ue.ue_mcp.ready();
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

    Array.from(container.children).forEach(child => {
      if (child.id !== 'noDownloadsState') child.remove();
    });
    return;
  }

  if (emptyState) emptyState.style.display = 'none';
  dot.style.display = 'block';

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

    if (d.localModels) {
      localModels = d.localModels;
      renderLocalModels();
      renderPresets();
      addLog('SYS', 'Local models registry updated');
    } else if (typeof d.activeModel !== 'undefined' || typeof d.isStandby !== 'undefined') {
      renderLocalModels();
    }

    if (d.downloads) {
      d.downloads.forEach(dl => {
        if (dl.status === 'complete') {
          delete activeDownloads[dl.file];
          addLog('DOWNLOAD', `Complete: ${dl.file}`, 'ok');
          flash(`◈ DOWNLOAD COMPLETE: ${dl.file}`);
          rescanModels();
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
