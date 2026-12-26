"use strict";

// Use only the browser's temporary activeTab grants. No omnipresent content
// script, background listener, service credential, server call or web origin API.
const addon = globalThis.browser ?? globalThis.chrome;
const handoff = (() => {
  const storage = addon.storage?.session;
  const $ = id => document.getElementById(id);
  const key = "portalReceiver";
  const ttl = 30 * 60 * 1000;
  let active = null;
  let connected = null;

  // This function runs in the extension's isolated world in the destination tab.
  // A new document cannot acquire the old isolated global by copying the DOM.
  // Pass only strings across the WebExtension/page boundary (Firefox Xray).
  function receive(action, expectedOrigin, nonce, raw) {
    if (window !== window.top || location.origin !== expectedOrigin || location.pathname !== "/" ||
        location.search || location.username || location.password) return false;
    const node = document.getElementById("companion-import");
    if (!node) return false;
    function accepted(name, detail) {
      return !node.dispatchEvent(new CustomEvent(name, {detail, cancelable: true}));
    }
    if (action === "pair") {
      const pending = node.dataset.pvPending;
      if (!/^[a-f0-9]{32}$/.test(pending) || !accepted("pv-pair", pending)) return false;
      globalThis.__pvReceiver = pending;
      return pending;
    }
    if (!nonce || globalThis.__pvReceiver !== nonce || node.dataset.pvReceiver !== nonce) return false;
    if (action === "revoke") {
      delete globalThis.__pvReceiver;
      return accepted("pv-revoke", nonce);
    }
    return action === "send" && accepted("pv-observation", nonce + "\n" + raw);
  }

  function isDestination(tab) {
    if (!tab?.url || tab.incognito || tab.title !== "Portal Validator") return false;
    const u = new URL(tab.url);
    return !u.username && !u.password && !u.search && u.pathname === "/" &&
      (u.protocol === "https:" ||
       (u.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(u.hostname)));
  }

  async function run(tabId, action, origin, nonce = "", raw = "") {
    const [response] = await addon.scripting.executeScript({
      target: {tabId}, func: receive, args: [action, origin, nonce, raw]
    });
    return response?.result;
  }

  function reset() {
    connected = null;
    $("send").checked = false;
    $("send-option").hidden = $("unpair").hidden = true;
    $("setup").hidden = !isDestination(active);
    $("connection").textContent = "To connect, enable pairing in your dashboard tab and open the companion there.";
    if (!$("setup").hidden) $("origin").textContent = new URL(active.url).origin;
  }

  async function current() {
    const link = (await storage.get(key))[key];
    if (!link) return null;
    const remaining = link.expires - Date.now();
    if (!(remaining > 0 && remaining <= ttl)) {
      await storage.remove(key);
      return null;
    }
    return link;
  }

  function show(link) {
    connected = link;
    $("setup").hidden = true;
    $("unpair").hidden = false;
    $("connection").textContent = "Dashboard destination until " +
      new Date(link.expires).toLocaleTimeString() + " · " + link.origin;
    if (active.id !== link.id) {
      $("send-option").hidden = false;
      $("send").checked = true;
      $("destination").textContent = "Send this check to " + link.origin;
    }
  }

  $("pair").addEventListener("click", async () => {
    $("pair").disabled = true;
    try {
      const [tab] = await addon.tabs.query({active: true, currentWindow: true});
      if (!isDestination(tab) || tab.id !== active.id || tab.url !== active.url || await current()) {
        throw new Error();
      }
      const origin = new URL(tab.url).origin;
      const nonce = await run(tab.id, "pair", origin);
      if (typeof nonce !== "string" || !/^[a-f0-9]{32}$/.test(nonce)) throw new Error();
      const link = {id: tab.id, origin, nonce, expires: Date.now() + ttl};
      await storage.set({[key]: link});
      show(link);
    } catch {
      $("connection").textContent = "Pairing unavailable. Enable pairing on the trusted dashboard, then reopen the companion.";
    } finally {
      $("pair").disabled = false;
    }
  });

  $("unpair").addEventListener("click", async () => {
    const link = connected;
    try {
      if (link && (await current())?.nonce === link.nonce) {
        await storage.remove(key);
        await run(link.id, "revoke", link.origin, link.nonce).catch(() => {});
      }
      reset();
    } catch {
      $("connection").textContent = "Could not confirm disconnection. Close the dashboard tab to revoke access.";
    }
  });

  (async () => {
    [active] = await addon.tabs.query({active: true, currentWindow: true});
    if (!storage || !active || active.incognito) throw new Error();
    const link = await current();
    if (link) show(link);
    else reset();
  })().catch(() => {
    $("connection").textContent = "Pairing is unavailable here. Use the local observation instead.";
  });

  async function submit(tab, raw) {
    const link = connected;
    if (!link || !$("send").checked) return;
    try {
      if (tab.incognito || tab.id === link.id || (await current())?.nonce !== link.nonce ||
          await run(link.id, "send", link.origin, link.nonce, raw) !== true) throw new Error();
      $("delivery").textContent = "Received by the paired dashboard. Automated results are unchanged.";
    } catch {
      $("delivery").textContent = "Delivery unconfirmed. Reconnect the dashboard or save the observation locally.";
      $("send").checked = false;
      try {
        if ((await current())?.nonce === link.nonce) await storage.remove(key);
        reset();
      } catch {
        $("connection").textContent = "Close the dashboard tab to revoke access.";
      }
    }
  }

  return {submit};
})();
