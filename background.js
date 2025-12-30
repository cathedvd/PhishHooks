chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type !== "check_url") return;

  (async () => {
    try {
      if (!msg.url) {
        sendResponse({ ok: false, error: "No URL provided" });
        return;
      }

      const response = await fetch("http://127.0.0.1:5000/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: msg.url })
      });

      const result = await response.json();
      sendResponse({ ok: true, result });

    } catch (err) {
      sendResponse({ ok: false, error: err.toString() });
    }
  })();

  return true;
});
