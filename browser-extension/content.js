/**
 * @file content.js
 * @description Extracts supported provider account metadata from the active
 * page and sends a normalized inference payload to the local Continuum engine.
 */

(async () => {
  console.log("[Continuum] Initializing observer on page:", window.location.href);

  const ENGINE_BASE_URL = "http://127.0.0.1:1421";
  const RETRY_INTERVAL_MS = 2000;
  const MAX_UNLOCK_RETRIES = 150;
  const EXTRACTION_RETRIES = 10;
  const EXTRACTION_RETRY_INTERVAL_MS = 1000;
  const OBSERVER_DEBOUNCE_MS = 1000;
  const OBSERVER_WINDOW_MS = 30000;
  const MIN_SERVICE_NAME_LENGTH = 2;
  const MAX_SERVICE_NAME_LENGTH = 80;
  const PROVIDER_BRANDS = new Set(["google", "google account", "gmail"]);

  const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));
  let lastIngestedSignature = "";

  /**
   * Polls the local engine until the encrypted vault can accept writes.
   *
   * @returns {Promise<boolean>} True when the vault is unlocked.
   */
  const waitForUnlockedVault = async () => {
    for (let attempt = 0; attempt <= MAX_UNLOCK_RETRIES; attempt += 1) {
      try {
        const statusRes = await fetch(`${ENGINE_BASE_URL}/status`);
        if (statusRes.ok) {
          const status = await statusRes.json();
          if (status.vault_unlocked) {
            return true;
          }
        }
      } catch (err) {
        console.error("[Continuum] Local engine is offline. Start the Continuum app to ingest data.", err);
        return false;
      }

      if (attempt === 0) {
        console.warn("[Continuum] Vault is locked. Unlock Continuum to ingest this live page data.");
      }

      await sleep(RETRY_INTERVAL_MS);
    }

    console.error("[Continuum] Timed out waiting for the vault to unlock. Reload this page after unlocking Continuum.");
    return false;
  };

  /**
   * Returns normalized visible text for a selector, or null when absent.
   *
   * @param {string} selector CSS selector from the provider manifest.
   * @returns {string | null} Extracted text.
   */
  const extractText = (selector) => {
    try {
      const el = document.querySelector(selector);
      return el ? normalizeText(el.innerText || el.textContent) : null;
    } catch (err) {
      console.warn("[Continuum] Ignoring unsupported selector:", selector, err);
      return null;
    }
  };

  /**
   * Returns all normalized visible text matches for a selector list.
   *
   * @param {string[]} selectors CSS selectors to query.
   * @returns {string[]} Unique text values in document order.
   */
  const extractAllText = (selectors = []) => {
    const values = [];
    selectors.forEach((selector) => {
      try {
        document.querySelectorAll(selector).forEach((el) => {
          const text = normalizeText(el.innerText || el.textContent);
          if (text) {
            values.push(text);
          }
        });
      } catch (err) {
        console.warn("[Continuum] Ignoring unsupported selector:", selector, err);
      }
    });
    return unique(values);
  };

  /**
   * Reads service labels from Google Account connection cards.
   *
   * Google Account pages do not expose stable semantic selectors for connected
   * apps. This parser therefore prefers likely card containers and extracts
   * the shortest useful app label from text, link labels, accessibility labels,
   * and image alt text.
   *
   * @returns {string[]} Plausible connected app names.
   */
  function extractGoogleConnectedServices() {
    const candidates = [];
    const containers = document.querySelectorAll(
      [
        ".mMsbvc",
        "main a[href*='/connections/']",
        "main a[href*='/permissions/']",
        "a[href^='connections/overview/']",
        "a[href*='/connections/overview/']",
        "main div[role='listitem']",
        "main li",
        "main [role='button']",
        "main [aria-label]",
      ].join(",")
    );

    containers.forEach((container) => {
      collectCandidateText(container, candidates);
      container.querySelectorAll("img[alt], [aria-label]").forEach((child) => {
        collectCandidateText(child, candidates);
      });
    });

    return filterServiceNames([
      ...candidates,
      ...extractGoogleInitDataServices(),
    ]);
  }

  /**
   * Extracts connected-app names from Google Account's bootstrapped data.
   *
   * The saved `/connections` page includes the complete app list in
   * `AF_initDataCallback` script blocks, even when visible DOM selectors are
   * unstable. Entries follow the shape:
   * `["connection-id",["App Name", ...]]`.
   *
   * @returns {string[]} Connected app names from script data.
   */
  function extractGoogleInitDataServices() {
    const values = [];
    const entryPattern = /\["AcBx[^"]+",\["((?:\\.|[^"\\])+)"/g;

    Array.from(document.scripts).forEach((script) => {
      const text = script.textContent || "";
      if (!text.includes("AF_initDataCallback") || !text.includes("AcBx")) {
        return;
      }

      for (const match of text.matchAll(entryPattern)) {
        const decoded = decodeGoogleDataString(match[1]);
        if (decoded) {
          values.push(decoded);
        }
      }
    });

    return filterServiceNames(values);
  }

  /**
   * Decodes the small subset of JavaScript string escaping used in Google data.
   *
   * @param {string} value Raw regex capture from a JavaScript string literal.
   * @returns {string | null} Decoded string value.
   */
  function decodeGoogleDataString(value) {
    try {
      return JSON.parse(`"${value}"`);
    } catch (_err) {
      return value
        .replace(/\\u003d/g, "=")
        .replace(/\\"/g, "\"")
        .replace(/\\\\/g, "\\");
    }
  }

  /**
   * Adds likely display labels from an element to a candidate list.
   *
   * @param {Element} element DOM element to inspect.
   * @param {string[]} candidates Mutable candidate collection.
   */
  function collectCandidateText(element, candidates) {
    const attrs = [
      element.getAttribute("aria-label"),
      element.getAttribute("title"),
      element.getAttribute("alt"),
    ];

    attrs.forEach((value) => {
      const normalized = normalizeServiceCandidate(value);
      if (normalized) {
        candidates.push(normalized);
      }
    });

    const text = element.innerText || element.textContent;
    if (!text) {
      return;
    }

    text
      .split(/\r?\n/)
      .map(normalizeServiceCandidate)
      .filter(Boolean)
      .forEach((value) => candidates.push(value));
  }

  /**
   * Checks whether any element exists for a selector.
   *
   * @param {string} selector CSS selector from the provider manifest.
   * @returns {boolean} Whether a matching element exists.
   */
  const hasElement = (selector) => {
    try {
      return document.querySelector(selector) !== null;
    } catch (err) {
      console.warn("[Continuum] Ignoring unsupported selector:", selector, err);
      return false;
    }
  };

  /**
   * Normalizes DOM text into a single-line display value.
   *
   * @param {string | null | undefined} value Raw DOM text.
   * @returns {string | null} Normalized text.
   */
  function normalizeText(value) {
    if (!value) {
      return null;
    }

    const firstLine = value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0);
    const normalized = (firstLine || value).replace(/\s+/g, " ").trim();
    return normalized.length > 0 ? normalized : null;
  }

  /**
   * Removes duplicate strings while preserving first-seen order.
   *
   * @param {string[]} values Candidate values.
   * @returns {string[]} Deduplicated values.
   */
  function unique(values) {
    const seen = new Set();
    return values.filter((value) => {
      const key = value.toLowerCase();
      if (seen.has(key)) {
        return false;
      }
      seen.add(key);
      return true;
    });
  }

  /**
   * Filters extracted text down to plausible service names.
   *
   * @param {string[]} values Raw visible labels.
   * @returns {string[]} Plausible connected app/service names.
   */
  function filterServiceNames(values) {
    const blocked = new Set([
      "google",
      "google account",
      "security",
      "sign in with google",
      "third-party apps & services",
      "third-party apps and services",
      "see all connections",
      "learn more",
      "view by",
      "info",
      "more info",
      "manage your google account",
      "connected services",
      "connections",
      "apps & services",
      "apps and services",
      "you can use your google account to sign in",
      "some third-party apps and services have access",
    ]);

    return unique(values)
      .map(normalizeServiceCandidate)
      .filter(Boolean)
      .filter((value) => {
        const key = value.toLowerCase();
        return (
          value.length >= MIN_SERVICE_NAME_LENGTH &&
          value.length <= MAX_SERVICE_NAME_LENGTH &&
          !blocked.has(key) &&
          !PROVIDER_BRANDS.has(key) &&
          !key.startsWith("http") &&
          !key.startsWith("learn more about") &&
          !key.includes("privacy policy") &&
          !key.includes("terms of service") &&
          !key.includes("show less") &&
          !key.includes("show more") &&
          !value.includes("@")
        );
      });
  }

  /**
   * Removes common Google Account status copy from a candidate app label.
   *
   * @param {string | null | undefined} value Raw candidate label.
   * @returns {string | null} Cleaned candidate label.
   */
  function normalizeServiceCandidate(value) {
    const normalized = normalizeText(value);
    if (!normalized) {
      return null;
    }

    const cleaned = normalized
      .replace(/\b(has access|access removed|connected|disconnect(ed)?|remove access)\b/gi, "")
      .replace(/\b(sign in with google|third-party app(s)?|third-party service(s)?)\b/gi, "")
      .replace(/\s+/g, " ")
      .replace(/^[\s:.-]+|[\s:.-]+$/g, "")
      .trim();

    return cleaned.length > 0 ? cleaned : null;
  }

  /**
   * Builds a normalized provider payload from currently visible page data.
   *
   * @param {object} provider Provider manifest entry.
   * @returns {object} Inference payload for the local engine.
   */
  function buildProviderPayload(provider) {
    const payload = {
      provider_id: provider.provider_id,
      anchor_id: provider.anchor_id,
      anchor_name: provider.anchor_name,
      recovery_emails: [],
      recovery_phones: [],
      connected_services: [],
      mfa_enabled: false,
      passkey_enabled: false
    };

    const extractedEmail = extractText(provider.selectors.recovery_email);
    const extractedPhone = extractText(provider.selectors.recovery_phone);

    if (extractedEmail) {
      payload.recovery_emails.push(extractedEmail);
    }
    if (extractedPhone) {
      payload.recovery_phones.push(extractedPhone);
    }

    payload.connected_services = filterServiceNames(
      [
        ...extractAllText(provider.selectors.connected_services),
        ...extractGoogleConnectedServices(),
      ]
    );
    payload.mfa_enabled = hasElement(provider.selectors.mfa_status);
    payload.passkey_enabled = hasElement(provider.selectors.passkey_status);

    return payload;
  }

  /**
   * Waits briefly for Google Account's async sections before final extraction.
   *
   * @param {object} provider Provider manifest entry.
   * @returns {Promise<object>} Best available provider payload.
   */
  async function waitForProviderPayload(provider) {
    let bestPayload = buildProviderPayload(provider);
    let bestScore = scorePayload(bestPayload);

    for (let attempt = 0; attempt < EXTRACTION_RETRIES; attempt += 1) {
      if (bestScore > 0 && attempt >= 3) {
        return bestPayload;
      }

      await sleep(EXTRACTION_RETRY_INTERVAL_MS);
      const nextPayload = buildProviderPayload(provider);
      const nextScore = scorePayload(nextPayload);
      if (nextScore >= bestScore) {
        bestPayload = nextPayload;
        bestScore = nextScore;
      }
    }

    return bestPayload;
  }

  /**
   * Scores payload richness to keep the most complete async extraction result.
   *
   * @param {object} payload Provider payload.
   * @returns {number} Completeness score.
   */
  function scorePayload(payload) {
    return (
      payload.recovery_emails.length +
      payload.recovery_phones.length +
      payload.connected_services.length +
      (payload.mfa_enabled ? 1 : 0) +
      (payload.passkey_enabled ? 1 : 0)
    );
  }

  /**
   * Creates a stable signature for de-duping repeated observer ingests.
   *
   * @param {object} payload Provider payload.
   * @returns {string} Deterministic payload signature.
   */
  function payloadSignature(payload) {
    return JSON.stringify({
      recovery_emails: [...payload.recovery_emails].sort(),
      recovery_phones: [...payload.recovery_phones].sort(),
      connected_services: [...payload.connected_services].sort(),
      mfa_enabled: payload.mfa_enabled,
      passkey_enabled: payload.passkey_enabled,
    });
  }

  /**
   * Sends a provider payload to the local Continuum engine once the vault is
   * ready, skipping exact duplicates.
   *
   * @param {object} payload Provider payload.
   * @returns {Promise<boolean>} Whether the payload was accepted.
   */
  async function ingestPayload(payload) {
    const signature = payloadSignature(payload);
    if (signature === lastIngestedSignature) {
      return false;
    }

    const vaultUnlocked = await waitForUnlockedVault();
    if (!vaultUnlocked) {
      return false;
    }

    try {
      const ingestRes = await fetch(`${ENGINE_BASE_URL}/ingest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(payload)
      });

      if (ingestRes.ok) {
        lastIngestedSignature = signature;
        console.log("[Continuum] Successfully ingested realtime user data.");
        return true;
      }

      const message = await ingestRes.text();
      if (ingestRes.status === 423) {
        console.warn("[Continuum] Vault locked before ingestion completed. Unlock Continuum and reload this page.", message);
      } else {
        console.error("[Continuum] Failed to ingest data:", message);
      }
    } catch (err) {
      console.error("[Continuum] Failed to connect to local Tauri app. Ensure it is running.", err);
    }

    return false;
  }

  /**
   * Observes the Google Account SPA for late-rendered app/service cards and
   * re-ingests only when the page reveals more linked services.
   *
   * @param {object} provider Provider manifest entry.
   */
  function observeLateConnectedServices(provider) {
    let timer = null;
    const stopAt = Date.now() + OBSERVER_WINDOW_MS;
    const observer = new MutationObserver(() => {
      if (Date.now() > stopAt) {
        observer.disconnect();
        return;
      }

      clearTimeout(timer);
      timer = setTimeout(async () => {
        const nextPayload = buildProviderPayload(provider);
        if (nextPayload.connected_services.length > 0) {
          console.log("[Continuum] Updated connected services:", nextPayload.connected_services);
        }
        await ingestPayload(nextPayload);
      }, OBSERVER_DEBOUNCE_MS);
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
    });

    setTimeout(() => observer.disconnect(), OBSERVER_WINDOW_MS);
  }

  // In a real scenario, this URL would be fetched from the extension packaging
  const manifestUrl = chrome.runtime.getURL("provider_manifests.json");
  const res = await fetch(manifestUrl);
  const manifests = await res.json();

  const provider = manifests.providers.find((p) => {
    const matchUrls = p.match_urls || [p.match_url];
    return matchUrls.some((matchUrl) => window.location.href.startsWith(matchUrl));
  });
  
  if (!provider) {
    console.log("[Continuum] No matching provider manifest for this URL.");
    return;
  }

  console.log("[Continuum] Matching provider found:", provider.provider_id);

  const payload = await waitForProviderPayload(provider);

  console.log("[Continuum] Inferred Payload:", payload);
  await ingestPayload(payload);
  observeLateConnectedServices(provider);
})();
