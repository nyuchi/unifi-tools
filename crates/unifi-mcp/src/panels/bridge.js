// The only script in this repository: the MCP Apps handshake, which a sandboxed panel cannot do
// without one. It draws nothing itself. The server renders the panel in Rust; this puts that
// markup in place and tells the host how tall it is. No library, no network, no storage.
(() => {
  "use strict";
  const KEY = "unifi-mcp/panel";
  const TOOL = "unifi_show_panel";
  const html = document.documentElement;
  const root = document.getElementById("panel");
  const full = document.getElementById("full");
  const waiting = new Map();
  let next = 1;
  let args = {};
  let canCall = false;
  let asked = false;
  let context = {};

  // Speak only to the page that framed this one, where the browser says which that is. A host may
  // have no web origin (a phone app does not), and then MCP Apps leaves only "any". Nothing sent
  // from here is private: the handshake, the panel's size and the arguments the host gave it.
  const framer = window.location.ancestorOrigins?.[0] ?? "";
  const target = framer.startsWith("https://") ? framer : "*";
  const post = (m) => window.parent.postMessage({ jsonrpc: "2.0", ...m }, target);
  const ask = (method, params) =>
    new Promise((ok, fail) => {
      const id = next++;
      waiting.set(id, { ok, fail });
      post({ id, method, params });
    });

  // The host's words and the tool's text are written as text, never as markup.
  const plain = (text) => {
    const p = document.createElement("p");
    p.className = "plain";
    p.textContent = text;
    root.replaceChildren(p);
  };

  // Times arrive in UTC; show them in the reader's own zone and language.
  const localTimes = () => {
    for (const t of root.querySelectorAll("time[datetime]")) {
      const d = new Date(t.dateTime);
      if (Number.isNaN(d.getTime())) continue;
      const how = { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" };
      try {
        t.textContent = d.toLocaleString(context.locale, { ...how, timeZone: context.timeZone });
      } catch {
        t.textContent = d.toLocaleString(undefined, how);
      }
    }
  };

  const show = (result) => {
    const markup = result?._meta?.[KEY];
    if (!result?.isError && typeof markup === "string") {
      root.innerHTML = markup; // escaped by the server's renderer; see panels.rs
      localTimes();
      return;
    }
    // Some hosts drop _meta, for example when a conversation is opened again. The tool only
    // reads, so ask once more; if that brings no panel either, show the tool's own words.
    if (!result?.isError && canCall && !asked) {
      asked = true;
      ask("tools/call", { name: TOOL, arguments: args }).then(show, () => show(result));
      return;
    }
    const text = (result?.content ?? []).filter((c) => c?.type === "text").map((c) => c.text);
    plain(text.join("\n") || "Nothing came back. Ask Claude to try again.");
  };

  const apply = (change) => {
    context = { ...context, ...change };
    if (context.theme === "light" || context.theme === "dark") html.dataset.theme = context.theme;
    const mode = context.displayMode ?? "inline";
    html.dataset.mode = mode;
    for (const side of ["top", "right", "bottom", "left"]) {
      const px = Number(context.safeAreaInsets?.[side]);
      html.style.setProperty(`--safe-${side}`, `${Number.isFinite(px) ? px : 0}px`);
    }
    full.hidden = mode !== "inline" || !(context.availableDisplayModes ?? []).includes("fullscreen");
    localTimes();
  };

  full.addEventListener("click", () => {
    ask("ui/request-display-mode", { mode: "fullscreen" }).then(
      (r) => apply({ displayMode: r?.mode ?? context.displayMode }),
      () => { full.hidden = true; },
    );
  });

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (e.source !== window.parent || m?.jsonrpc !== "2.0") return;
    if (m.method === undefined) {
      const w = waiting.get(m.id);
      waiting.delete(m.id);
      if (w) m.error ? w.fail(m.error) : w.ok(m.result);
    } else if (m.id !== undefined) {
      const known = m.method === "ping" || m.method === "ui/resource-teardown";
      if (!known && window.parent === window) return; // our own request, where nothing frames the page
      post(known ? { id: m.id, result: {} } : { id: m.id, error: { code: -32601, message: "Method not found" } });
    } else if (m.method === "ui/notifications/tool-input") {
      args = m.params?.arguments ?? {};
    } else if (m.method === "ui/notifications/tool-result") {
      show(m.params);
    } else if (m.method === "ui/notifications/tool-cancelled") {
      plain("This was stopped before the panel was ready.");
    } else if (m.method === "ui/notifications/host-context-changed") {
      apply(m.params ?? {});
    }
  });

  let last = "";
  const tellSize = () => {
    if (html.dataset.mode !== "inline") return;
    const size = { width: Math.ceil(window.innerWidth), height: Math.ceil(document.body.offsetHeight) };
    const now = `${size.width}x${size.height}`;
    if (now === last) return;
    last = now;
    post({ method: "ui/notifications/size-changed", params: size });
  };

  ask("ui/initialize", {
    appInfo: { name: "unifi-panel", version: "1.0.0" },
    appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
    protocolVersion: "2026-01-26",
  }).then(
    (r) => {
      canCall = Boolean(r?.hostCapabilities?.serverTools);
      apply(r?.hostContext ?? {});
      post({ method: "ui/notifications/initialized", params: {} });
      new ResizeObserver(tellSize).observe(document.body);
    },
    () => plain("This app could not open the panel. The answer is in the conversation."),
  );
})();
