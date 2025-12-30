function isValidURL(url) {
  try {
    if (!url.includes("://")) url = "http://" + url;
    const parsed = new URL(url);
    const domainRegex = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    return domainRegex.test(parsed.hostname);
  } catch (e) {
    return false;
  }
}

function vtMatchText(vtResult, threshold = 3) {
  if (!vtResult || !vtResult.vt_checked) {
    return "No Match";
  }

  const malicious = vtResult.malicious || 0;
  const suspicious = vtResult.suspicious || 0;
  const totalDetections = malicious + suspicious;

  return totalDetections >= threshold
    ? "MATCH FOUND"
    : "No Match";
}

document.getElementById("checkBtn").addEventListener("click", () => {
  const urlInput = document.getElementById("urlInput").value.trim();
  const resultDiv = document.getElementById("result");

  if (!urlInput) {
    resultDiv.innerText = "Please enter a URL";
    resultDiv.style.background = "rgba(255,255,255,0.1)";
    resultDiv.style.color = "#99c0ff";
    resultDiv.style.fontSize = "13px";
    return;
  }

  if (!isValidURL(urlInput)) {
    resultDiv.innerText = "Please enter a valid URL";
    resultDiv.style.background = "rgba(255,255,255,0.1)";
    resultDiv.style.color = "#ffcc88";
    resultDiv.style.fontSize = "13px";
    return;
  }

  const dummyFeatures = Array(79).fill(0);
  if (!dummyFeatures || dummyFeatures.length === 0) {
    resultDiv.innerText = "No features to send";
    resultDiv.style.background = "rgba(255,255,255,0.1)";
    resultDiv.style.color = "#99c0ff";
    resultDiv.style.fontSize = "13px";
    return;
  }

  resultDiv.innerText = "Checking...";
  resultDiv.style.background = "rgba(255,255,255,0.1)";
  resultDiv.style.color = "#fff";
  resultDiv.style.fontSize = "14px";

  chrome.runtime.sendMessage(
    { type: "check_url", url: urlInput },
    (response) => {
      if (!response) {
        resultDiv.innerText = "Error: No response from server";
        resultDiv.style.background = "rgba(255,0,80,0.1)";
        resultDiv.style.color = "#ff7f8d";
        resultDiv.style.fontSize = "13px";
        return;
      }

      if (response.ok) {
        const prediction = response.result.prediction;
        const expandedUrl = response.result.expanded_url || urlInput;

        const vtOriginal = response.result.virustotal?.original;
        const vtExpanded = response.result.virustotal?.expanded;
        
        const originalVTText = vtMatchText(vtOriginal);
        const expandedVTText = vtMatchText(vtExpanded);
        const vtOverride = response.result.vt_override || false;

        // Add "(VT match)" to prediction if override happened
        let displayPrediction = "This URL seems " + prediction || "Unknown";
        if (vtOverride) {
          displayPrediction = "Phishing (Blacklist)";
        }

        resultDiv.innerText =
          `${displayPrediction}\n\n` +
          `VirusTotal:\n` +
          `Original URL: ${originalVTText}\n` +
          `Expanded URL: ${expandedVTText}\n\n` +
          `Expanded URL: ${expandedUrl}`;


        if (vtOverride || prediction.toLowerCase() === "phishy") {
            // Red for phishing/malicious
            resultDiv.style.background = "rgba(255,0,80,0.2)";
            resultDiv.style.color = "#ff4f6d";
        } else {
            // Green for benign
            resultDiv.style.background = "rgba(0,255,150,0.2)";
            resultDiv.style.color = "#00ffaa";
        }
      } else {
        resultDiv.innerText = `Error: ${response.error}`;
        resultDiv.style.background = "rgba(255,0,80,0.1)";
        resultDiv.style.color = "#ff7f8d";
        resultDiv.style.fontSize = "13px";
      }
    }
  );

});

const toggleBtn = document.getElementById("toggleTooltipBtn");

chrome.storage.sync.get(["tooltipEnabled"], (data) => {
  let enabled;
  if (data.tooltipEnabled === undefined) {
    enabled = true;
    chrome.storage.sync.set({ tooltipEnabled: enabled });
  } else {
    enabled = data.tooltipEnabled;
  }
  updateToggleButton(enabled);
});

toggleBtn.addEventListener("click", () => {
  chrome.storage.sync.get(["tooltipEnabled"], (data) => {
    const newState = !data.tooltipEnabled;
    chrome.storage.sync.set({ tooltipEnabled: newState }, () => {
      updateToggleButton(newState);
    });
  });
});

function updateToggleButton(state) {
  if (state) {
    toggleBtn.textContent = "Tooltip: ON";
    toggleBtn.classList.add("on");
  } else {
    toggleBtn.textContent = "Tooltip: OFF";
    toggleBtn.classList.remove("on");
  }
}
