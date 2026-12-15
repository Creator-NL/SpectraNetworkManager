let transcriptData = {};
let currentProfile = '';

window.addEventListener('DOMContentLoaded', () => {
  addLog('SYS', 'Transcript Viewer UI initialized');
  setTimeout(() => {
      if (window.ue && window.ue.ue_mcp) {
        window.ue.ue_mcp.ready();
      } else {
        console.log("UE_READY"); 
      }
  }, 400);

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
  console.log('UE_CLOSE_WIDGET:spectra_transcript');
}

function requestRefresh() {
  addLog('REQ', 'Refreshing transcripts...', 'cyan');
  console.log('UE_REFRESH_TRANSCRIPT:');
}

function injectTranscript() {
  const role = document.getElementById('injectRole').value;
  const content = document.getElementById('injectContent').value.trim();
  
  if (!currentProfile || !content) {
    addLog('ERR', 'Profile and Content required', 'err');
    return;
  }
  
  const payload = JSON.stringify({ profile: currentProfile, role: role, content: content });
  console.log('UE_INJECT_TRANSCRIPT:' + payload);
  addLog('INJ', 'Injecting message...', 'ok');
  
  document.getElementById('injectContent').value = '';
}

window.updateFromUEBase64 = function(base64) {
  try {
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const jsonStr = new TextDecoder().decode(bytes);
    transcriptData = JSON.parse(jsonStr);
    
    updateProfileDropdown();
    addLog('SYS', 'Transcripts synchronized');
  } catch(e) { 
    addLog('ERR', 'Base64 decode failed', 'err'); 
  }
};

function updateProfileDropdown() {
  const sel = document.getElementById('profileSelect');
  const profiles = Object.keys(transcriptData);
  
  if (profiles.length === 0) {
    sel.innerHTML = '<option value="">No Profiles Found</option>';
    renderTranscript([]);
    return;
  }
  
  sel.innerHTML = '';
  profiles.forEach(p => {
    const opt = document.createElement('option');
    opt.value = p;
    opt.textContent = p.toUpperCase();
    sel.appendChild(opt);
  });
  
  if (!profiles.includes(currentProfile)) {
    currentProfile = profiles[0];
  }
  sel.value = currentProfile;
  changeProfile();
}

function changeProfile() {
  currentProfile = document.getElementById('profileSelect').value;
  if (!currentProfile) return;
  document.getElementById('transcriptTitle').textContent = `TRANSCRIPT: ${currentProfile.toUpperCase()}`;
  renderTranscript(transcriptData[currentProfile]);
}

function renderTranscript(messages) {
  const list = document.getElementById('chatList');
  list.innerHTML = '';
  
  if (!messages || messages.length === 0) {
    list.innerHTML = '<div class="empty-state">NO MESSAGES IN HISTORY</div>';
    return;
  }
  
  messages.forEach((m, index) => {
    const role = m.role || 'unknown';
    let name = m.sender_name || m.role;
    let content = m.content || '';
    let time = m.timestamp || '';
    
    let roleClass = 'role-assistant';
    let msgClass = 'msg-item';
    
    if (role === 'user') {
      roleClass = 'role-user';
      msgClass = 'msg-item user';
    } else if (role === 'system') {
      roleClass = 'role-system';
      msgClass = 'msg-item system';
    }
    
    const safeContent = content.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const rawContentBase64 = btoa(unescape(encodeURIComponent(content)));
    
    const div = document.createElement('div');
    div.className = msgClass;
    div.id = `msg-${index}`;
    div.innerHTML = `
      <div class="msg-header">
        <span class="${roleClass}">${name.toUpperCase()}</span>
        <div style="display:flex; gap:12px; align-items:center;">
          <span class="msg-time">${time}</span>
          <div class="msg-actions">
            <button class="btn-micro" onclick="startEdit(${index}, '${rawContentBase64}')">EDIT</button>
            <button class="btn-micro danger" onclick="deleteMessage(${index})">DEL</button>
          </div>
        </div>
      </div>
      <div class="msg-content" id="msg-content-${index}">${safeContent}</div>
    `;
    list.appendChild(div);
  });
  
  list.scrollTop = list.scrollHeight;
}

function deleteMessage(index) {
  if (!currentProfile) return;
  const payload = JSON.stringify({ profile: currentProfile, index: index });
  console.log('UE_DELETE_TRANSCRIPT:' + payload);
  addLog('DEL', `Deleted message at index ${index}`, 'warn');
}

function startEdit(index, base64Content) {
  const contentDiv = document.getElementById(`msg-content-${index}`);
  if (!contentDiv) return;
  
  const rawContent = decodeURIComponent(escape(atob(base64Content)));
  
  contentDiv.innerHTML = `
    <textarea id="edit-area-${index}" class="edit-area">${rawContent}</textarea>
    <div style="margin-top: 8px; text-align: right;">
      <button class="btn-micro" onclick="cancelEdit(${index}, '${base64Content}')">CANCEL</button>
      <button class="btn-micro" style="border-color:var(--cyan); color:var(--cyan);" onclick="saveEdit(${index})">SAVE</button>
    </div>
  `;
}

function cancelEdit(index, base64Content) {
  const contentDiv = document.getElementById(`msg-content-${index}`);
  if (!contentDiv) return;
  const rawContent = decodeURIComponent(escape(atob(base64Content)));
  const safeContent = rawContent.replace(/</g, '&lt;').replace(/>/g, '&gt;');
  contentDiv.innerHTML = safeContent;
}

function saveEdit(index) {
  if (!currentProfile) return;
  const textarea = document.getElementById(`edit-area-${index}`);
  if (!textarea) return;
  
  const newContent = textarea.value.trim();
  const payload = JSON.stringify({ profile: currentProfile, index: index, content: newContent });
  console.log('UE_EDIT_TRANSCRIPT:' + payload);
  addLog('EDIT', `Saved message at index ${index}`, 'cyan');
}
