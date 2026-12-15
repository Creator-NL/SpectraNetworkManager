// Spectra Browser Guard - Popup Script
document.addEventListener("DOMContentLoaded", async () => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  const badge = document.getElementById("statusBadge");
  const toggleShorts = document.getElementById("toggleShorts");
  const toggleStreams = document.getElementById("toggleStreams");
  const toggleAds = document.getElementById("toggleAds");
  const btnElementPicker = document.getElementById("btnElementPicker");
  const btnAiInvestigatePicker = document.getElementById("btnAiInvestigatePicker");

  api.runtime.sendMessage({ type: "get_status" }, (res) => {
    if (res) {
      if (badge) {
        badge.className = res.connected ? "badge badge-on" : "badge badge-off";
        badge.innerText = res.connected ? "CONNECTED" : "STANDALONE";
      }
      if (toggleShorts && res.blockYouTubeShorts !== undefined) {
        toggleShorts.checked = res.blockYouTubeShorts;
      }
      if (toggleAds && res.blockYouTubeAds !== undefined) {
        toggleAds.checked = res.blockYouTubeAds;
      }
      const adsCounter = document.getElementById("adsSkippedCount");
      if (adsCounter) {
        adsCounter.textContent = String(res.adsSkipped || 0);
      }
    }
  });

  function startPickerInActiveTab(messageType) {
    try {
      const queryTabs = api.tabs.query ? api.tabs.query({ active: true, currentWindow: true }) : null;
      if (queryTabs && typeof queryTabs.then === "function") {
        queryTabs.then((tabs) => {
          if (tabs && tabs[0] && tabs[0].id) {
            api.tabs.sendMessage(tabs[0].id, { type: messageType }).catch(() => {});
            window.close();
          }
        }).catch(() => {});
      } else if (api.tabs && api.tabs.query) {
        api.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs && tabs[0] && tabs[0].id) {
            api.tabs.sendMessage(tabs[0].id, { type: messageType });
            window.close();
          }
        });
      }
    } catch (err) {
      console.warn("Picker start note:", err);
    }
  }

  if (btnElementPicker) {
    btnElementPicker.addEventListener("click", () => startPickerInActiveTab("start_element_picker"));
  }

  if (btnAiInvestigatePicker) {
    btnAiInvestigatePicker.addEventListener("click", () => startPickerInActiveTab("start_ai_investigator_picker"));
  }

  if (toggleShorts) {
    toggleShorts.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-shorts",
        enabled: toggleShorts.checked
      });
    });
  }

  if (toggleStreams) {
    toggleStreams.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-video-stream",
        enabled: toggleStreams.checked
      });
    });
  }

  if (toggleAds) {
    toggleAds.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-ads",
        enabled: toggleAds.checked
      });
    });
  }
});
