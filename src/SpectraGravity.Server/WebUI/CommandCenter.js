// CommandCenter.js - Cybernetic Workspace & Neural Terminal

function updateClock() {
    const now = new Date();
    const clockEl = document.getElementById('clock');
    if (clockEl) {
        clockEl.textContent = now.toLocaleTimeString('en-US', { hour12: false });
    }
}
setInterval(updateClock, 1000);
updateClock();

const chatLog = document.getElementById('chatLog');
const chatInput = document.getElementById('chatInput');
const sendBtn = document.getElementById('sendBtn');
const toolLog = document.getElementById('toolLog');
const convListEl = document.getElementById('conversationList');
const activeConvTitleEl = document.getElementById('activeConvTitle');

// Conversations state modeled after Antigravity Workspaces (Image 3)
let conversations = [
    {
        id: 'mcp-server',
        title: 'MCP Server',
        meta: 'Antigravity_Code • 5m',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'MCP Server session ready. Spectra tool registry online.', type: 'system' }
        ]
    },
    {
        id: 'spectra-capture',
        title: 'SpectraCaptureIt',
        meta: 'Antigravity_Code • 6h',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'Vision sensor and capture pipeline initialized. Ready for viewport snapshot queries.', type: 'system' }
        ]
    },
    {
        id: 'spectra-network',
        title: 'SpectraNetworkManager',
        meta: 'Antigravity_Code • 1h',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'NetworkManager listening on ports :8080 (Kestrel) and :11434 (Ollama bridge).', type: 'system' }
        ]
    },
    {
        id: 'tetro3d-dedicated',
        title: 'Tetro3D Dedicated',
        meta: 'Antigravity_Code • 5d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'Tetro3D Dedicated server workspace loaded.', type: 'system' }
        ]
    },
    {
        id: 'spectra-groundzero',
        title: 'SpectraGroundZero',
        meta: 'Antigravity_Code • 8d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'SpectraGroundZero spatial physics environment ready.', type: 'system' }
        ]
    },
    {
        id: 'quest-toys',
        title: 'Quest 3 Room Toys',
        meta: 'Antigravity_Code • 10d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'Meta Quest 3 spatial tracking and room anchor tools ready.', type: 'system' }
        ]
    },
    {
        id: 'spectra-xr',
        title: 'SpectraXR',
        meta: 'Antigravity_Code • 15d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'XR runtime link active.', type: 'system' }
        ]
    },
    {
        id: 'spectra-virtualvr',
        title: 'SpectraVirtualVR',
        meta: 'Antigravity_Code • 15d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'Virtual VR rig initialized.', type: 'system' }
        ]
    },
    {
        id: 'nav-core',
        title: 'NavCore',
        meta: 'Antigravity_Code • 15d',
        activeDot: true,
        messages: [
            { sender: 'System', text: 'NavCore pathfinding and waypoint generation online.', type: 'system' }
        ]
    },
    {
        id: 'coqui-tts',
        title: 'Coqui TTS',
        meta: 'Antigravity_Code • 15d',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'MetaHuman voice synthesis profile active. Coqui XTTS streaming ready.', type: 'system' }
        ]
    },
    {
        id: 'spectra-debloat',
        title: 'SpectraDebloat',
        meta: 'Antigravity_Code • 20d',
        activeDot: true,
        messages: [
            { sender: 'System', text: 'Asset memory optimizer and VRAM debloat active.', type: 'system' }
        ]
    },
    {
        id: 'biohazard-corp',
        title: 'Biohazard Corp Spectra Suite',
        meta: 'Spectra Suite • Ready',
        activeDot: false,
        messages: [
            { sender: 'System', text: 'Biohazard Corp workspace synced with Spectra Suite bridge.', type: 'system' }
        ]
    }
];

let activeConvId = 'mcp-server';
let currentStreamingDiv = null;

// Base64 helper decoding function for safe text transport
function b64DecodeUnicode(str) {
    try {
        return decodeURIComponent(atob(str).split('').map(function(c) {
            return '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2);
        }).join(''));
    } catch (e) {
        return "";
    }
}

// Render Conversation List
function renderConversations() {
    if (!convListEl) return;
    convListEl.innerHTML = '';
    
    conversations.forEach(conv => {
        const item = document.createElement('div');
        item.className = 'conv-item' + (conv.id === activeConvId ? ' active' : '');
        item.onclick = () => switchConversation(conv.id);
        
        const dotStyle = conv.activeDot ? 'background:#2979ff; box-shadow:0 0 6px #2979ff;' : '';
        item.innerHTML = `
            <div class="conv-title">
                <span>${conv.title}</span>
                <span class="conv-dot" style="${dotStyle}"></span>
            </div>
            <div class="conv-meta">
                <span>📁</span>
                <span>${conv.meta}</span>
            </div>
        `;
        convListEl.appendChild(item);
    });

    const activeConv = conversations.find(c => c.id === activeConvId);
    if (activeConv && activeConvTitleEl) {
        activeConvTitleEl.textContent = activeConv.title.toUpperCase();
    }
}

function switchConversation(convId) {
    activeConvId = convId;
    renderConversations();
    renderActiveChatLog();
}

function createNewConversation() {
    const title = prompt("Enter conversation title:", `Workspace Session #${conversations.length + 1}`);
    if (!title || !title.trim()) return;

    const newId = 'conv_' + Date.now();
    conversations.unshift({
        id: newId,
        title: title.trim(),
        meta: 'Antigravity_Code • Just now',
        messages: [
            { sender: 'System', text: `Session '${title.trim()}' initialized. Ready for prompts.`, type: 'system' }
        ]
    });
    switchConversation(newId);
}

function renderActiveChatLog() {
    if (!chatLog) return;
    chatLog.innerHTML = '';
    currentStreamingDiv = null;

    const conv = conversations.find(c => c.id === activeConvId);
    if (conv && conv.messages) {
        conv.messages.forEach(m => {
            appendChatMessage(m.sender, m.text, m.type, false);
        });
    }
    chatLog.scrollTop = chatLog.scrollHeight;
}

// Add message to chat UI
function appendChatMessage(sender, text, type, save = true) {
    if (!chatLog) return null;
    const msgDiv = document.createElement('div');
    msgDiv.className = `chat-msg msg-${type}`;
    
    let senderPrefix = '';
    if (type === 'user') senderPrefix = '[YOU]: ';
    else if (type === 'ai') senderPrefix = `[${sender.toUpperCase()}]: `;
    else if (type === 'error') senderPrefix = '[ERROR]: ';
    else if (type === 'system') senderPrefix = '';
    
    msgDiv.textContent = senderPrefix + text;
    chatLog.appendChild(msgDiv);
    chatLog.scrollTop = chatLog.scrollHeight;

    if (save) {
        const conv = conversations.find(c => c.id === activeConvId);
        if (conv) {
            conv.messages.push({ sender, text, type });
        }
    }
    return msgDiv;
}

// Add tool log
function appendToolLog(text, isResult = false) {
    if (!toolLog) return;
    const entry = document.createElement('div');
    entry.className = 'tool-entry';
    entry.style.color = isResult ? 'var(--green)' : 'var(--cyan)';
    entry.textContent = `> ${text}`;
    toolLog.appendChild(entry);
    toolLog.scrollTop = toolLog.scrollHeight;
}

// Handle Send
function sendMessage() {
    const text = chatInput.value.trim();
    if (!text) return;
    
    appendChatMessage('User', text, 'user', true);
    chatInput.value = '';
    
    // Forward to C# via synthetic bridge
    console.log(`UE_CHAT_MSG:${text}`);
}

function sendQuickPrompt(promptText) {
    if (chatInput) {
        chatInput.value = promptText;
        sendMessage();
    }
}

if (sendBtn) sendBtn.addEventListener('click', sendMessage);
if (chatInput) {
    chatInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            sendMessage();
        }
    });
}

function triggerSnapshot() {
    console.log("UE_SNAPSHOT_REQUEST");
    appendToolLog("Vision snapshot requested from local multimodal viewport...");
}

// ─── Global functions called from C# via ExecuteScriptAsync ───

window.ShowThinkingIndicator = function() {
    let indicator = document.getElementById('thinkingIndicator');
    if (!indicator) {
        indicator = document.createElement('div');
        indicator.id = 'thinkingIndicator';
        indicator.className = 'chat-msg msg-ai msg-thinking';
        indicator.textContent = '[SPECTRA is generating...]';
        chatLog.appendChild(indicator);
    }
    indicator.style.display = 'block';
    chatLog.scrollTop = chatLog.scrollHeight;
};

window.HideThinkingIndicator = function() {
    const indicator = document.getElementById('thinkingIndicator');
    if (indicator) {
        indicator.style.display = 'none';
    }
};

window.AppendStreamToken = function(b64Token) {
    const token = b64DecodeUnicode(b64Token);
    window.HideThinkingIndicator();

    if (!currentStreamingDiv) {
        currentStreamingDiv = document.createElement('div');
        currentStreamingDiv.className = 'chat-msg msg-ai msg-streaming';
        
        const prefix = document.createElement('span');
        prefix.textContent = '[SPECTRA]: ';
        prefix.style.opacity = '0.7';
        prefix.style.color = 'var(--cyan)';
        currentStreamingDiv.appendChild(prefix);
        
        const content = document.createElement('span');
        content.className = 'stream-content';
        currentStreamingDiv.appendChild(content);
        
        chatLog.appendChild(currentStreamingDiv);
    }
    
    const contentSpan = currentStreamingDiv.querySelector('.stream-content');
    if (contentSpan) {
        contentSpan.textContent += token;
    }
    chatLog.scrollTop = chatLog.scrollHeight;
};

window.FinalizeMessage = function(b64Role, b64Content, b64Sender) {
    const role = b64DecodeUnicode(b64Role);
    const content = b64DecodeUnicode(b64Content);
    const sender = b64DecodeUnicode(b64Sender) || 'Spectra';

    window.HideThinkingIndicator();

    if (currentStreamingDiv) {
        currentStreamingDiv.remove();
        currentStreamingDiv = null;
    }
    appendChatMessage(sender, content, 'ai', true);
    chatLog.scrollTop = chatLog.scrollHeight;
};

window.ShowError = function(b64Error) {
    const errorText = b64DecodeUnicode(b64Error);
    window.HideThinkingIndicator();
    if (currentStreamingDiv) {
        currentStreamingDiv.remove();
        currentStreamingDiv = null;
    }
    appendChatMessage('System', errorText, 'error', true);
};

window.SetConnectionStatus = function(isConnected) {
    const el = document.getElementById('connStatus');
    if (el) {
        if (isConnected) {
            el.textContent = "ENGINE ONLINE";
            el.style.color = "var(--green)";
        } else {
            el.textContent = "MODEL OFFLINE";
            el.style.color = "var(--pink)";
        }
    }
};

// Initialize on boot
window.addEventListener('DOMContentLoaded', () => {
    renderConversations();
    renderActiveChatLog();
    console.log("UE_READY");
});
