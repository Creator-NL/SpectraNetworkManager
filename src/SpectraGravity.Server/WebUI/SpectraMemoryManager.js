let allData = {};
let currentProfile = 'Global';
let currentMemories = {};

window.addEventListener('DOMContentLoaded', () => {
  const overlay = document.getElementById('bootOverlay');
  const mainUI = document.getElementById('mainUI');
  const bootStatus = document.getElementById('bootStatus');

  setTimeout(() => { if(bootStatus) bootStatus.textContent = 'NEURAL REGISTRY VERIFIED'; }, 800);
  setTimeout(() => {
    if(overlay) overlay.style.opacity = '0';
    if(mainUI) mainUI.classList.remove('hidden');
    setTimeout(() => {
      if(overlay) overlay.remove();
      addLog('SYS', 'Memory Manager UI initialized');
      if (window.ue && window.ue.ue_mcp) {
        window.ue.ue_mcp.ready();
      } else {
        console.log("UE_READY"); 
      }
    }, 400);
  }, 1200);

  // Hijack native <select> elements and turn them into custom HTML dropdowns
  // This fixes the Unreal Engine WebBrowser (CEF) bug where OS popups render upside down
  const selects = document.querySelectorAll('select');
  selects.forEach(select => {
    select.style.display = 'none';
    const wrapper = document.createElement('div');
    wrapper.className = 'custom-select';
    const trigger = document.createElement('div');
    trigger.className = 'custom-select-trigger';
    const optionsDiv = document.createElement('div');
    optionsDiv.className = 'custom-select-options';
    
    const updateTrigger = () => {
      trigger.innerHTML = `<span>${select.options[select.selectedIndex]?.text || 'Select...'}</span> <span>▼</span>`;
    };
    const updateOptions = () => {
      optionsDiv.innerHTML = '';
      Array.from(select.options).forEach((opt, idx) => {
        const optionEl = document.createElement('div');
        optionEl.className = 'custom-option';
        optionEl.textContent = opt.text;
        optionEl.onclick = (e) => {
          e.stopPropagation();
          select.selectedIndex = idx;
          updateTrigger();
          optionsDiv.classList.remove('open');
          select.dispatchEvent(new Event('change'));
        };
        optionsDiv.appendChild(optionEl);
      });
      updateTrigger();
    };
    updateOptions();
    
    const observer = new MutationObserver(updateOptions);
    observer.observe(select, { childList: true });
    
    trigger.onclick = (e) => {
      e.stopPropagation();
      const isOpen = optionsDiv.classList.contains('open');
      document.querySelectorAll('.custom-select-options').forEach(el => el.classList.remove('open'));
      if (!isOpen) optionsDiv.classList.add('open');
    };
    
    wrapper.appendChild(trigger);
    wrapper.appendChild(optionsDiv);
    select.parentNode.insertBefore(wrapper, select.nextSibling);
  });
  
  document.addEventListener('click', () => {
    document.querySelectorAll('.custom-select-options').forEach(el => el.classList.remove('open'));
  });
});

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
  if (stream.children.length > 40) stream.removeChild(stream.firstChild);
  stream.scrollTop = stream.scrollHeight;
}

function closeWidget() {
  console.log('UE_CLOSE_WIDGET:spectra_memory_manager');
  addLog('SYS', 'Close widget requested', 'warn');
}

function requestMemoryRefresh() {
  addLog('REQ', 'Refreshing database...', 'cyan');
  console.log('UE_REFRESH_MEMORY:');
}

function getProfileKey() {
  // Convert display name back to profile key for C++
  return currentProfile === 'Global' ? '' : currentProfile;
}

function injectMemory() {
  const key = document.getElementById('injectKey').value.trim();
  const val = document.getElementById('injectValue').value.trim();
  
  if (!key || !val) {
    addLog('ERR', 'Key and Value are required!', 'err');
    return;
  }
  
  const payload = JSON.stringify({ key: key, value: val, profile: getProfileKey() });
  console.log('UE_INJECT_MEMORY:' + payload);
  addLog('INJ', `Injecting key "${key}" into ${currentProfile}`, 'ok');
  
  document.getElementById('injectKey').value = '';
  document.getElementById('injectValue').value = '';
}

function removeMemory(key) {
  const payload = JSON.stringify({ key: key, profile: getProfileKey() });
  console.log('UE_REMOVE_MEMORY:' + payload);
  addLog('DEL', `Removing key "${key}" from ${currentProfile}`, 'warn');
}

function editMemory(key, val) {
  document.getElementById('injectKey').value = key;
  document.getElementById('injectValue').value = val;
}

window.updateFromUEBase64 = function(base64) {
  try {
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const jsonStr = new TextDecoder().decode(bytes);
    allData = JSON.parse(jsonStr);
    
    updateProfileDropdown();
    addLog('SYS', 'Memory database synchronized');
  } catch(e) { 
    addLog('ERROR', 'Base64 decode failed: ' + e.message, 'err'); 
  }
};

function updateProfileDropdown() {
  const sel = document.getElementById('profileSelect');
  const profiles = allData.profiles || ['Global'];
  
  sel.innerHTML = '';
  profiles.forEach(p => {
    const opt = document.createElement('option');
    opt.value = p;
    const memories = (allData.memories && allData.memories[p]) ? allData.memories[p] : {};
    const count = Object.keys(memories).length;
    opt.textContent = `${p.toUpperCase()} (${count} facts)`;
    sel.appendChild(opt);
  });
  
  if (!profiles.includes(currentProfile)) {
    currentProfile = profiles[0] || 'Global';
  }
  sel.value = currentProfile;
  changeProfile();
}

function changeProfile() {
  currentProfile = document.getElementById('profileSelect').value;
  currentMemories = (allData.memories && allData.memories[currentProfile]) ? allData.memories[currentProfile] : {};
  document.getElementById('searchBar').value = '';
  renderMemories(currentMemories);
}

function filterMemories() {
  const query = document.getElementById('searchBar').value.trim().toLowerCase();
  if (!query) {
    renderMemories(currentMemories);
    return;
  }
  
  const filtered = {};
  for (const [k, v] of Object.entries(currentMemories)) {
    let val = (typeof v === 'object' && v.value) ? v.value : (typeof v === 'string' ? v : JSON.stringify(v));
    if (k.toLowerCase().includes(query) || val.toLowerCase().includes(query)) {
      filtered[k] = v;
    }
  }
  renderMemories(filtered);
}

function renderMemories(data) {
  const list = document.getElementById('memoryList');
  const countEl = document.getElementById('memoryCount');
  list.innerHTML = '';
  
  const keys = Object.keys(data);
  countEl.textContent = `${keys.length} memories in ${currentProfile}`;
  
  if (keys.length === 0) {
    list.innerHTML = '<div class="empty-state">NO MEMORIES FOUND</div>';
    return;
  }
  
  keys.forEach(k => {
    let val = data[k];
    if (typeof val === 'object' && val.value) {
      val = val.value; 
    }
    
    const div = document.createElement('div');
    div.className = 'memory-item';
    
    const safeKey = k.replace(/'/g, "\\'").replace(/"/g, '&quot;');
    const safeValHTML = (typeof val === 'string' ? val : JSON.stringify(val));
    const safeValArg = safeValHTML.replace(/'/g, "\\'").replace(/"/g, '&quot;').replace(/\n/g, '\\n');
    
    div.innerHTML = `
      <div class="memory-key">${safeKey}</div>
      <div class="memory-val">${safeValHTML}</div>
      <div class="memory-actions">
        <button class="btn-small secondary" onclick="editMemory('${safeKey}', '${safeValArg}')">EDIT</button>
        <button class="btn-small danger" onclick="removeMemory('${safeKey}')">DELETE</button>
      </div>
    `;
    list.appendChild(div);
  });
}
