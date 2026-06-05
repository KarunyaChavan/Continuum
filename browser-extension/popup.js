/**
 * @file popup.js
 * @description Displays local Continuum engine connectivity and vault readiness
 * status in the browser extension popup.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const indicator = document.getElementById("status-indicator");
  const text = document.getElementById("status-text");

  try {
    const res = await fetch("http://127.0.0.1:1421/status");
    if (res.ok) {
      const status = await res.json();
      if (status.vault_unlocked) {
        indicator.classList.remove("inactive");
        text.textContent = "Connected: Vault Unlocked";
      } else {
        indicator.classList.add("inactive");
        text.textContent = "Connected: Unlock Vault";
      }
    } else {
      text.textContent = "Engine Unavailable";
    }
  } catch (err) {
    text.textContent = "Engine Offline";
  }
});
