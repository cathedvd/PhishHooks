let tooltip;
let hoverTimeout;
let currentLink = null;
let isLoading = false;

document.addEventListener("mouseover", async (e) => {
  try {
    if (!chrome?.storage?.sync?.get) return;
    chrome.storage.sync.get(["tooltipEnabled"], (data) => {
      if (!data || !data.tooltipEnabled) return;
      const link = e.target?.closest?.("a[href]");
      if (!link) return;

      // If hovering over the same link, don't restart
      if (currentLink === link) return;
      
      currentLink = link;
      clearTimeout(hoverTimeout);

      hoverTimeout = setTimeout(() => {
        showTooltip(link, link.href);
      }, 1000);
    });
  } catch (err) {
    console.error(err);
  }
});

document.addEventListener("mouseout", (e) => {
  try {
    if (!chrome?.storage?.sync?.get) return;
    chrome.storage.sync.get(["tooltipEnabled"], (data) => {
      if (!data || !data.tooltipEnabled) return;
      const link = e.target?.closest?.("a[href]");
      if (!link) return;

      const relatedTarget = e.relatedTarget;
      if (!link.contains(relatedTarget) && relatedTarget !== tooltip) {
        clearTimeout(hoverTimeout);
        currentLink = null;
        
        if (!isLoading) {
          removeTooltip();
        } else {
          setTimeout(() => {
            if (!currentLink) {
              removeTooltip();
            }
          }, 500);
        }
      }
    });
  } catch (err) {
    console.error(err);
  }
});

document.addEventListener("mouseover", (e) => {
  if (tooltip && e.target === tooltip) {
    clearTimeout(hoverTimeout);
  }
});

function showTooltip(element, url) {
  removeTooltip();
  isLoading = true;
  
  tooltip = document.createElement("div");
  tooltip.innerText = "🔍 Analyzing URL...";
  
  // Modern styling
  tooltip.style.position = "fixed";
  tooltip.style.padding = "16px 18px";
  tooltip.style.background = "rgba(0, 0, 0, 0.92)";
  tooltip.style.color = "#ffffff";
  tooltip.style.fontSize = "14px";
  tooltip.style.fontWeight = "600";
  tooltip.style.fontFamily = "'SF Pro Display', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
  tooltip.style.borderRadius = "12px";
  tooltip.style.zIndex = "999999";
  tooltip.style.border = "2px solid rgba(139, 92, 246, 0.4)";
  tooltip.style.boxShadow = "0 8px 32px rgba(0, 0, 0, 0.6), 0 0 0 1px rgba(255, 255, 255, 0.1)";
  tooltip.style.backdropFilter = "blur(12px)";
  tooltip.style.whiteSpace = "pre-line";
  tooltip.style.maxWidth = "380px";
  tooltip.style.minWidth = "280px";
  tooltip.style.pointerEvents = "auto";
  tooltip.style.lineHeight = "1.7";
  tooltip.style.letterSpacing = "0.3px";
  
  // Smooth entrance animation
  tooltip.style.opacity = "0";
  tooltip.style.transform = "translateY(-8px)";
  tooltip.style.transition = "opacity 0.2s ease, transform 0.2s ease";

  document.body.appendChild(tooltip);
  
  const rect = element.getBoundingClientRect();
  const tooltipHeight = 200; // Approximate height
  const spaceBelow = window.innerHeight - rect.bottom;
  const spaceAbove = rect.top;
  
  // Position tooltip above or below based on available space
  if (spaceBelow < tooltipHeight && spaceAbove > spaceBelow) {
    tooltip.style.bottom = (window.innerHeight - rect.top + 8) + "px";
    tooltip.style.top = "auto";
  } else {
    tooltip.style.top = rect.bottom + 8 + "px";
    tooltip.style.bottom = "auto";
  }
  
  tooltip.style.left = Math.max(8, Math.min(rect.left, window.innerWidth - 388)) + "px";

  // Trigger animation
  setTimeout(() => {
    tooltip.style.opacity = "1";
    tooltip.style.transform = "translateY(0)";
  }, 10);

  extractFeaturesAndPredict(url);
}

function removeTooltip() {
  if (tooltip) {
    tooltip.style.opacity = "0";
    tooltip.style.transform = "translateY(-8px)";
    setTimeout(() => {
      if (tooltip) tooltip.remove();
      tooltip = null;
    }, 200);
  }
  isLoading = false;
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



async function extractFeaturesAndPredict(url) {
  try {
    chrome.runtime.sendMessage(
      { type: "check_url", url: url },
      (response) => {
        isLoading = false;
        
        if (!tooltip) return;

        if (!response) {
          tooltip.innerText = "❌ Error: No response from server";
          tooltip.style.background = "rgba(220, 38, 38, 0.95)";
          tooltip.style.borderColor = "rgba(239, 68, 68, 0.6)";
          tooltip.style.color = "#ffffff";
          return;
        }

        if (response.ok) {
          const prediction = response.result.prediction;
          const expandedUrl = response.result.expanded_url || url;

          const vtOriginal = response.result.virustotal?.original;
          const vtExpanded = response.result.virustotal?.expanded;
          
          const originalVTText = vtMatchText(vtOriginal);
          const expandedVTText = vtMatchText(vtExpanded);
          const vtOverride = response.result.vt_override || false;

          let displayPrediction = "This URL seems "+ prediction || "Unknown";
          let statusIcon = "❓";
          
          if (vtOverride) {
            statusIcon = "🛡️";
          } else if (prediction.toLowerCase() === "phishy") {
            statusIcon = "⚠️";
          } else if (prediction.toLowerCase() === "safe") {
            statusIcon = "✓";
          }

          tooltip.innerHTML = 
            `<div style="font-size: 16px; font-weight: 700; margin-bottom: 14px; padding-bottom: 12px; border-bottom: 2px solid rgba(255, 255, 255, 0.15); color: #ffffff;">` +
            `${statusIcon} ${displayPrediction}` +
            `</div>` +
            `<div style="font-size: 13px; line-height: 1.8; color: #ffffff;">` +
            `<div style="margin-bottom: 10px; font-weight: 700; font-size: 14px; color: #ffffff;">VirusTotal:</div>` +
            `<div style="margin-left: 14px; margin-bottom: 6px; color: #ffffff; font-weight: 500;">Original: ${originalVTText}</div>` +
            `<div style="margin-left: 14px; margin-bottom: 14px; color: #ffffff; font-weight: 500;">Expanded: ${expandedVTText}</div>` +
            `<div style="margin-top: 12px; padding-top: 12px; border-top: 2px solid rgba(255, 255, 255, 0.15); font-size: 12px; color: #e5e5e5; word-break: break-all; font-weight: 500;">` +
            `${expandedUrl}` +
            `</div>` +
            `</div>`;

          // Color based on prediction - darker backgrounds with white text
          if (vtOverride || prediction.toLowerCase() === "phishy") {
            tooltip.style.background = "rgba(220, 38, 38, 0.95)";
            tooltip.style.borderColor = "rgba(239, 68, 68, 0.6)";
            tooltip.style.color = "#ffffff";
          } else if (prediction.toLowerCase() === "safe") {
            tooltip.style.background = "rgba(21, 128, 61, 0.95)";
            tooltip.style.borderColor = "rgba(34, 197, 94, 0.6)";
            tooltip.style.color = "#ffffff";
          } else {
            tooltip.style.background = "rgba(71, 85, 105, 0.95)";
            tooltip.style.borderColor = "rgba(100, 116, 139, 0.6)";
            tooltip.style.color = "#ffffff";
          }
        } else {
          tooltip.innerText = `❌ Error: ${response.error}`;
          tooltip.style.background = "rgba(220, 38, 38, 0.95)";
          tooltip.style.borderColor = "rgba(239, 68, 68, 0.6)";
          tooltip.style.color = "#ffffff";
        }
      }
    );
  } catch (err) {
    console.error(err);
    isLoading = false;
    if (tooltip) {
      tooltip.innerText = "❌ Error: " + err.message;
      tooltip.style.background = "rgba(220, 38, 38, 0.95)";
      tooltip.style.borderColor = "rgba(239, 68, 68, 0.6)";
      tooltip.style.color = "#ffffff";
    }
  }
}

chrome.storage.sync.get(["tooltipEnabled"], (data) => {
  if (data.tooltipEnabled === undefined) {
    chrome.storage.sync.set({ tooltipEnabled: true });
  }
});