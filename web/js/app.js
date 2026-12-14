// CertLedger verifier: hashes files locally and reads the registry through a public RPC endpoint.
// Everything shown on screen is built with textContent, because certificate numbers and QR payloads
// come from untrusted sources (links, files, QR codes).

import { ethers } from "../vendor/ethers-6.17.0.min.js";
import { REGISTRY_ABI } from "./abi.js";

const STATUS = ["unknown", "valid", "expired", "revoked", "superseded"];
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const ZERO32 = ethers.ZeroHash;

const $ = (id) => document.getElementById(id);
const state = { cfg: null, provider: null, registry: null, context: null };

// ------------------------------------------------------------------------------------------ helpers

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const certIdOf = (label) => (HEX32.test(label) ? label.toLowerCase() : ethers.id(label));
const short = (hex) => `${hex.slice(0, 10)}…${hex.slice(-8)}`;
const fmtTime = (ts) =>
  new Date(Number(ts) * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

async function sha256Hex(file) {
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return ethers.hexlify(new Uint8Array(digest));
}

function toView(r) {
  return {
    status: STATUS[Number(r.status)] ?? "unknown",
    certId: r.certId,
    docHash: r.docHash,
    issuer: r.issuer,
    issuedAt: r.issuedAt,
    expiresAt: r.expiresAt,
    revokedAt: r.revokedAt,
    supersededBy: r.supersededBy,
    issuerActive: r.issuerActive,
  };
}

// ------------------------------------------------------------------------------------------ setup

async function loadConfig() {
  for (const path of ["runtime/config.json", "config.json"]) {
    try {
      const res = await fetch(path, { cache: "no-store" });
      if (res.ok) return await res.json();
    } catch {
      /* try next */
    }
  }
  throw new Error("no config.json found next to this page");
}

function setNetwork(ok, text) {
  const net = $("net");
  net.classList.toggle("is-up", ok);
  net.classList.toggle("is-down", !ok);
  $("net-label").textContent = text;
}

async function init() {
  wireInputs();
  try {
    const cfg = await loadConfig();
    if (!ethers.isAddress(cfg.registry)) throw new Error("config.json has no valid registry address");
    state.cfg = cfg;
    const network = ethers.Network.from(Number(cfg.chainId));
    state.provider = new ethers.JsonRpcProvider(cfg.rpcUrl, network, { staticNetwork: network });
    state.registry = new ethers.Contract(cfg.registry, REGISTRY_ABI, state.provider);

    const [chainId, code] = await Promise.all([
      state.provider.send("eth_chainId", []),
      state.provider.getCode(cfg.registry),
    ]);
    if (Number(chainId) !== Number(cfg.chainId)) throw new Error(`RPC is on chain ${Number(chainId)}`);
    if (code === "0x") throw new Error("no registry contract at the configured address");
    setNetwork(true, cfg.networkName || `Chain ${cfg.chainId}`);

    const link = $("registry-link");
    link.textContent = short(cfg.registry);
    link.title = cfg.registry;
    link.href = cfg.explorer ? `${cfg.explorer.replace(/\/$/, "")}/address/${cfg.registry}` : "#";
    renderSamples(cfg.samples || []);
    await applyFragment();
  } catch (err) {
    setNetwork(false, "Registry unavailable");
    showMessage("none", "Registry unavailable", String(err.message || err));
  }
}

function renderSamples(samples) {
  if (!samples.length) return;
  const list = $("sample-list");
  for (const s of samples) {
    list.append(
      el("li", {}, el("a", { href: s.href, download: "" }, s.name), el("span", {}, s.note || "")),
    );
  }
  $("samples").hidden = false;
}

// ------------------------------------------------------------------------------------------ inputs

function wireInputs() {
  const drop = $("drop");
  ["dragenter", "dragover"].forEach((t) =>
    drop.addEventListener(t, (e) => {
      e.preventDefault();
      drop.classList.add("is-over");
    }),
  );
  ["dragleave", "drop"].forEach((t) =>
    drop.addEventListener(t, (e) => {
      e.preventDefault();
      drop.classList.remove("is-over");
    }),
  );
  drop.addEventListener("drop", (e) => handleFiles([...e.dataTransfer.files]));
  $("file-input").addEventListener("change", (e) => {
    handleFiles([...e.target.files]);
    e.target.value = "";
  });
  $("lookup").addEventListener("submit", (e) => {
    e.preventDefault();
    const label = $("cert-number").value.trim();
    if (label) lookupContext({ label, certId: certIdOf(label) }, { matched: null });
  });
  $("scan-btn").addEventListener("click", startCamera);
  $("camera-stop").addEventListener("click", stopCamera);
  $("qr-image").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (file) handleQrText(await decodeQrImage(file));
  });
  window.addEventListener("hashchange", applyFragment);
}

/** Parse verification parameters from a URL fragment: id, h (doc hash), root and proof (batch). */
function parseParams(fragment) {
  const p = new URLSearchParams(fragment.replace(/^#/, ""));
  const label = p.get("id");
  if (!label) return null;
  const ctx = { label, certId: certIdOf(label) };
  const h = p.get("h");
  if (h) {
    if (!HEX32.test(h)) return { error: "The link contains a malformed document fingerprint." };
    ctx.h = h.toLowerCase();
  }
  const root = p.get("root");
  if (root) {
    const proof = (p.get("proof") || "").split(",").filter(Boolean);
    if (!HEX32.test(root) || !proof.every((x) => HEX32.test(x)) || !ctx.h) {
      return { error: "The link contains a malformed batch proof." };
    }
    Object.assign(ctx, { root, proof });
  }
  return ctx;
}

async function applyFragment() {
  if (!state.registry || !location.hash) return;
  const ctx = parseParams(location.hash);
  if (!ctx) return;
  if (ctx.error) return showMessage("bad", "Invalid verification link", ctx.error);
  await lookupContext(ctx, { matched: null, source: "link" });
}

function handleQrText(text) {
  if (!text) return showMessage("none", "No QR code found", "Try a sharper, well-lit image of the code.");
  let fragment = "";
  try {
    fragment = new URL(text).hash;
  } catch {
    /* not a URL */
  }
  const ctx = fragment && parseParams(fragment);
  if (!ctx) {
    return showMessage("none", "Not a CertLedger code", "This QR code does not contain a verification link.");
  }
  if (ctx.error) return showMessage("bad", "Invalid verification code", ctx.error);
  // Only the parameters are used. The lookup always goes to this page's configured registry, so a
  // code pointing at some other website cannot change where the answer comes from.
  lookupContext(ctx, { matched: null, source: "qr" });
}

async function handleFiles(files) {
  if (!state.registry || !files.length) return;
  const receipts = [];
  const docs = [];
  for (const f of files) {
    if (/\.receipt\.json$/i.test(f.name) || (f.type === "application/json" && f.size < 64_000)) {
      try {
        const r = JSON.parse(await f.text());
        if (r && r.version === 1 && HEX32.test(r.certId) && HEX32.test(r.docHash)) {
          receipts.push(r);
          continue;
        }
      } catch {
        /* not a receipt: treat as a document */
      }
    }
    docs.push(f);
  }

  if (receipts.length) {
    const r = receipts[0];
    if (Number(r.chainId) !== Number(state.cfg.chainId) || r.registry.toLowerCase() !== state.cfg.registry.toLowerCase()) {
      return showMessage("bad", "Receipt is for another registry",
        `This receipt was issued on chain ${r.chainId} at ${r.registry}, not the registry this page checks.`);
    }
    state.context = {
      label: r.certificate, certId: r.certId.toLowerCase(), h: r.docHash.toLowerCase(),
      root: r.batchRoot || null, proof: r.proof || [],
    };
  }

  if (!docs.length) {
    if (state.context) return lookupContext(state.context, { matched: null, source: "receipt" });
    return;
  }

  const file = docs[0];
  showBusy(`Computing the fingerprint of ${file.name}…`);
  const hash = await sha256Hex(file);
  const ctx = state.context;

  if (ctx && ctx.h) {
    if (hash !== ctx.h) return showMismatch(ctx, file, hash);
    return lookupContext(ctx, { matched: true, fileName: file.name });
  }
  const view = toView(await state.registry.verify(hash));
  if (view.status === "unknown") {
    return render(view, { fileName: file.name, docHash: hash, matched: true });
  }
  render(view, { matched: true, fileName: file.name });
}

// ------------------------------------------------------------------------------------------ lookups

async function lookupContext(ctx, opts) {
  state.context = ctx;
  showBusy("Checking the registry…");
  try {
    let view;
    if (ctx.root) {
      view = toView(await state.registry.verifyBatchEntry(ctx.root, ctx.certId, ctx.h, ctx.proof));
      view.batchRoot = ctx.root;
    } else if (ctx.h) {
      view = toView(await state.registry.verify(ctx.h));
      if (view.status !== "unknown" && view.certId.toLowerCase() !== ctx.certId) {
        return showMessage("bad", "Inconsistent verification link",
          `The fingerprint in this link belongs to a different certificate than “${ctx.label}”.`);
      }
    } else {
      view = toView(await state.registry.getCertificate(ctx.certId));
    }
    render(view, { ...opts, label: ctx.label });
  } catch (err) {
    showMessage("none", "Lookup failed", String(err.shortMessage || err.message || err));
  }
}

async function revocationReason(view) {
  try {
    const from = Number(state.cfg.deployBlock || 0);
    const r = state.registry;
    const logs = view.batchRoot
      ? [
          ...(await r.queryFilter(r.filters.BatchRevoked(view.batchRoot), from)),
          ...(await r.queryFilter(r.filters.BatchEntryRevoked(view.batchRoot, view.certId), from)),
        ]
      : await r.queryFilter(r.filters.CertificateRevoked(view.certId), from);
    const last = logs.at(-1);
    return last ? last.args.reason : null;
  } catch {
    return null; // some public RPC endpoints limit log queries
  }
}

// ------------------------------------------------------------------------------------------ rendering

const ICONS = {
  ok: "M5 12.5l4.5 4.5L19 7.5",
  warn: "M12 7v6m0 4h.01",
  bad: "M7 7l10 10M17 7L7 17",
  none: "M9.5 9a2.5 2.5 0 114 2c-.9.6-1.5 1.1-1.5 2.2M12 17h.01",
  busy: "",
};

function verdict(tone, title, text) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  if (ICONS[tone]) {
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", ICONS[tone]);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "2.4");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.append(path);
  }
  return el("div", { class: "verdict" },
    el("div", { class: "verdict__badge" }, svg),
    el("div", {}, el("h2", {}, title), text ? el("p", {}, text) : null));
}

function show(tone, ...children) {
  const box = $("result");
  box.className = `result tone-${tone}`;
  box.replaceChildren(...children.filter(Boolean));
  box.hidden = false;
  if (tone !== "busy") box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

const showBusy = (text) => show("busy", verdict("busy", "Checking…", text));
const showMessage = (tone, title, text) => show(tone, verdict(tone, title, text));

function showMismatch(ctx, file, hash) {
  show("bad",
    verdict("bad", "Does not match",
      `“${file.name}” is not the document registered as ${ctx.label}. It may have been altered, ` +
      "re-saved or replaced."),
    el("p", { class: "note" }, "Checking a different certificate? ",
      el("button", { class: "linklike", type: "button",
        onclick: () => { state.context = null; handleFiles([file]); } },
        "Check this file on its own")),
    el("dl", { class: "facts" },
      el("dt", {}, "Expected fingerprint"), el("dd", { class: "mono" }, ctx.h),
      el("dt", {}, "This file’s fingerprint"), el("dd", { class: "mono" }, hash)));
}

/** The registry stores certificate numbers hashed. Let the reader confirm the number printed on
 *  the document against the on-chain ID without the number ever being stored in clear. */
function numberCheck(certId) {
  const result = el("small", { "aria-live": "polite" });
  const input = el("input", { "aria-label": "Certificate number printed on the document",
    placeholder: "Number printed on the document", spellcheck: "false", autocomplete: "off" });
  const form = el("form", { class: "numcheck", onsubmit: (e) => {
    e.preventDefault();
    const label = input.value.trim();
    if (!label) return;
    const ok = certIdOf(label) === certId.toLowerCase();
    result.className = ok ? "numcheck__ok" : "numcheck__bad";
    result.textContent = ok ? `✓ “${label}” is this certificate’s number.`
      : `✗ “${label}” is not this certificate’s number.`;
  } }, input, el("button", { type: "submit", class: "secondary" }, "Check"));
  return el("div", {},
    el("small", {}, "Stored as a hash. Type the number printed on the document to confirm it:"),
    form, result, el("small", { class: "mono numcheck__id" }, certId));
}

const COPY = {
  valid: ["ok", "Valid", "Registered by an accredited issuer and currently in force."],
  expired: ["warn", "Expired", "Genuine, but its validity period has ended."],
  revoked: ["bad", "Revoked", "The issuer has withdrawn this certificate. Do not rely on it."],
  superseded: ["warn", "Superseded", "Genuine, but replaced by a newer certificate. Ask for the current one."],
};

function render(view, opts) {
  if (view.status === "unknown") {
    const viaFile = opts.matched === true;
    const text = viaFile
      ? "No certificate with this fingerprint is registered. The file may have been altered or re-saved, " +
        "or it was never registered. If it was issued in a batch, drop its .receipt.json together with it."
      : `Nothing is registered under “${opts.label}”. Check the number. Certificates issued in a batch ` +
        "can only be checked with their receipt or QR code.";
    return show("none",
      verdict("none", "Not registered", text),
      opts.docHash ? el("dl", { class: "facts" },
        el("dt", {}, "File"), el("dd", {}, opts.fileName),
        el("dt", {}, "Fingerprint (SHA-256)"), el("dd", { class: "mono" }, opts.docHash)) : null);
  }

  const [tone, title, text] = COPY[view.status];
  const issuerDd = el("dd", {}, el("span", { class: "mono" }, view.issuer));
  const revokedDd = view.revokedAt ? el("dd", {}, fmtTime(view.revokedAt)) : null;

  let note;
  if (opts.matched === true) {
    note = el("p", { class: "note" }, el("strong", {}, "File matches. "),
      `${opts.fileName ? `“${opts.fileName}”` : "The file"} is byte-for-byte the registered document.`);
  } else {
    note = el("p", { class: "note" }, el("strong", {}, "Registry record only. "),
      "This confirms the certificate exists. To confirm that your copy is the genuine document, drop the file above.");
  }

  const facts = el("dl", { class: "facts" },
    el("dt", {}, "Certificate"), el("dd", {}, opts.label || numberCheck(view.certId)),
    el("dt", {}, "Issued by"), issuerDd,
    el("dt", {}, "Issued"), el("dd", {}, fmtTime(view.issuedAt)),
    el("dt", {}, "Expires"), el("dd", {}, Number(view.expiresAt) ? fmtTime(view.expiresAt) : "No expiry date"),
    revokedDd && el("dt", {}, "Revoked"), revokedDd,
    view.supersededBy !== ZERO32 && el("dt", {}, "Replaced by"),
    view.supersededBy !== ZERO32 && el("dd", {},
      el("button", { class: "linklike", type: "button",
        onclick: () => lookupContext({ label: null, certId: view.supersededBy }, { matched: null }) },
        "Show the replacement certificate"),
      el("br"), el("small", { class: "mono" }, view.supersededBy)),
    view.batchRoot && el("dt", {}, "Issued in batch"),
    view.batchRoot && el("dd", { class: "mono" }, view.batchRoot),
    el("dt", {}, "Fingerprint (SHA-256)"), el("dd", { class: "mono" }, view.docHash));

  show(tone, verdict(tone, title, text), note, facts);

  // Details that need extra calls are filled in afterwards.
  state.registry.getIssuer(view.issuer).then(([info, active]) => {
    const extra = active ? null : el("small", {}, ` · accreditation withdrawn ${fmtTime(info.removedAt)}`);
    issuerDd.replaceChildren(...[el("strong", {}, info.name), extra, el("br"),
      el("small", { class: "mono" }, view.issuer)].filter(Boolean));
  }).catch(() => {});
  if (revokedDd) {
    revocationReason(view).then((reason) => {
      if (reason) revokedDd.append(el("br"), el("small", {}, `Reason: ${reason}`));
    });
  }
}

// ------------------------------------------------------------------------------------------ QR

async function decodeQrImage(file) {
  const bitmap = await createImageBitmap(file);
  if ("BarcodeDetector" in window) {
    try {
      const codes = await new BarcodeDetector({ formats: ["qr_code"] }).detect(bitmap);
      if (codes.length) return codes[0].rawValue;
    } catch {
      /* fall back to jsQR */
    }
  }
  const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  const g = canvas.getContext("2d", { willReadFrequently: true });
  g.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const img = g.getImageData(0, 0, canvas.width, canvas.height);
  return window.jsQR?.(img.data, img.width, img.height)?.data || null;
}

let stream = null;
let scanning = false;

async function startCamera() {
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  } catch (err) {
    return showMessage("none", "Camera unavailable", "Allow camera access, or use “QR image…” instead.");
  }
  const video = $("video");
  video.srcObject = stream;
  await video.play();
  $("camera").hidden = false;
  scanning = true;
  const canvas = document.createElement("canvas");
  const g = canvas.getContext("2d", { willReadFrequently: true });
  const detector = "BarcodeDetector" in window ? new BarcodeDetector({ formats: ["qr_code"] }) : null;

  const tick = async () => {
    if (!scanning) return;
    let text = null;
    if (video.readyState >= 2) {
      if (detector) {
        const codes = await detector.detect(video).catch(() => []);
        text = codes[0]?.rawValue || null;
      } else if (window.jsQR) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        g.drawImage(video, 0, 0);
        const img = g.getImageData(0, 0, canvas.width, canvas.height);
        text = window.jsQR(img.data, img.width, img.height)?.data || null;
      }
    }
    if (text) {
      stopCamera();
      handleQrText(text);
    } else {
      setTimeout(tick, 200);
    }
  };
  tick();
}

function stopCamera() {
  scanning = false;
  stream?.getTracks().forEach((t) => t.stop());
  stream = null;
  $("camera").hidden = true;
}

init();
