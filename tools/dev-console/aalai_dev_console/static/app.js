"use strict";

// Everything typed or received stays in page memory: nothing is put in the URL or in browser
// storage. Responses are shown with textContent only, so a body can never inject markup.

const OWN_TARGET = "";
const NO_TOKEN = "";
const HISTORY_LIMIT = 50;
const callHistory = [];
const deviceTokens = new Map(); // AALAI ID -> device token

const $ = (id) => document.getElementById(id);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const segment = (value) => encodeURIComponent(value.trim());

// Each form's data-call names one of these: form values -> the request to make.
const CALLS = {
  createIdentity: (f) => ({
    target: "identity", method: "POST", path: "/internal/v1/identities",
    body: f.type ? { kind: f.kind, identifier: { type: f.type, value: f.value } } : { kind: f.kind },
  }),
  getIdentity: (f) => ({ target: "identity", method: "GET", path: `/internal/v1/identities/${segment(f.id)}` }),
  lookup: (f) => ({
    target: "identity", method: "POST", path: "/internal/v1/identifiers:lookup",
    body: { type: f.type, value: f.value },
  }),
  addIdentifier: (f) => ({
    target: "identity", method: "POST", path: `/internal/v1/identities/${segment(f.id)}/identifiers`,
    body: { type: f.type, value: f.value },
  }),
  touchDevice: (f) => {
    const body = {};
    if (f.name) body.name = f.name;
    if (f.platform) body.platform = f.platform;
    const token = f.device_token.trim() || deviceTokens.get(f.id.trim());
    if (token) body.device_token = token;
    return {
      target: "identity", method: "POST", path: `/internal/v1/identities/${segment(f.id)}/devices:touch`, body,
      remember: (reply) => {
        if (reply && reply.device_token) deviceTokens.set(f.id.trim(), reply.device_token);
      },
    };
  },
  linkExternal: (f) => ({
    target: "identity", method: "POST", path: "/internal/v1/external-links:link",
    body: { system: f.system, external_id: f.external_id, identity_id: f.identity_id.trim() },
  }),
  resolveExternal: (f) => ({
    target: "identity", method: "POST", path: "/internal/v1/external-links:resolve",
    body: { system: f.system, external_id: f.external_id },
  }),
  getClient: (f) => ({ target: "identity", method: "GET", path: `/internal/v1/clients/${segment(f.id)}` }),
  platformDid: () => ({ target: "gateway", method: "GET", path: "/.well-known/did.json" }),
  identityDid: (f) => {
    const id = f.id.trim();
    const ulid = id.slice(id.lastIndexOf("_") + 1);
    return { target: "gateway", method: "GET", path: `/id/${segment(ulid)}/did.json` };
  },
  pseudonyms: (f) => ({
    target: "identity", method: "POST", path: "/internal/v1/pseudonyms:compute",
    body: { identity_ids: f.ids.split(/[\s,]+/).filter(Boolean) },
  }),
  verifyCredential: (f) => ({
    target: "gateway", method: "POST", path: "/v1/identity/credentials:verify",
    body: { credential: f.credential.trim() },
  }),
  verifyCard: (f) => ({
    target: "gateway", method: "POST", path: "/v1/identity/card:verify",
    body: { payload: f.payload.trim() },
  }),
  discovery: () => ({ target: "gateway", method: "GET", path: "/.well-known/openid-configuration" }),
  jwks: () => ({ target: "gateway", method: "GET", path: "/.well-known/jwks.json" }),
  refreshToken: (f) => ({
    target: "gateway", method: "POST", path: "/v1/auth/token", body: { refresh_token: f.refresh_token.trim() },
  }),
  verifyAudit: () => ({ target: "audit", method: "GET", path: "/internal/v1/audit/verify" }),
  raw: (f) => {
    let body = null;
    if (f.body.trim()) {
      body = JSON.parse(f.body);
      if (body === null || typeof body !== "object" || Array.isArray(body)) {
        throw new Error("the body must be a JSON object");
      }
    }
    return { target: "identity", method: f.method, path: f.path, body };
  },
};

function show(status, body) {
  $("status").textContent = status;
  $("response").textContent = typeof body === "string" ? body : JSON.stringify(body, null, 2);
}

async function fetchJson(url, options) {
  const resp = await fetch(url, options);
  const data = await resp.json();
  return { resp, data };
}

async function makeCall(request) {
  const target = $("target").value || request.target;
  // The gateway is the public edge: no service token ever goes through it.
  const actAs = target === "gateway" ? NO_TOKEN : $("act-as").value;
  const call = { target, method: request.method, path: request.path, body: request.body ?? null,
                 as: actAs || null };
  const entry = { method: call.method, target, path: call.path, status: "failed", summary: "", body: null };
  try {
    const { resp, data } = await fetchJson("/api/call", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(call),
    });
    if (resp.ok) {
      entry.status = data.status;
      entry.summary = `${data.status} from ${target} in ${data.elapsed_ms} ms`;
      entry.body = data.body;
      if (data.status < 300 && request.remember) request.remember(data.body);
    } else {
      entry.status = resp.status;
      entry.summary = `${resp.status} from the console: the call was not answered by ${target}`;
      entry.body = data;
    }
  } catch (error) {
    entry.summary = "The console did not answer";
    entry.body = String(error);
  }
  show(entry.summary, entry.body);
  callHistory.unshift(entry);
  callHistory.length = Math.min(callHistory.length, HISTORY_LIMIT);
  renderHistory();
}

function renderHistory() {
  $("history").replaceChildren(...callHistory.map((entry) => {
    const button = element("button", `${entry.status}  ${entry.method} ${entry.target} ${entry.path}`);
    button.type = "button";
    button.addEventListener("click", () => show(entry.summary, entry.body));
    const item = element("li");
    item.append(button);
    return item;
  }));
}

async function checkHealth() {
  try {
    const [services, versions] = await Promise.all([fetchJson("/api/services"), fetchJson("/api/version")]);
    $("versions").textContent = `Platform ${versions.data.platform}, console ${versions.data.console}`;
    $("health").replaceChildren(...services.data.map((service) => {
      const row = element("tr");
      row.append(element("td", service.name), element("td", service.url),
                 element("td", service.healthy ? "up" : "down", service.healthy ? "up" : "down"));
      return row;
    }));
  } catch (error) {
    $("versions").textContent = `The console did not answer: ${error}`;
  }
}

function setUpTabs() {
  const sections = [...document.querySelectorAll("section[data-title]")];
  const buttons = sections.map((section) => {
    const button = element("button", section.dataset.title);
    button.type = "button";
    button.addEventListener("click", () => open(section));
    return button;
  });
  function open(chosen) {
    sections.forEach((section, i) => {
      section.hidden = section !== chosen;
      buttons[i].classList.toggle("active", section === chosen);
    });
  }
  $("tabs").append(...buttons);
  open(sections[0]);
}

function setUpForms() {
  for (const form of document.querySelectorAll("form[data-call]")) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(form));
      let request;
      try {
        request = CALLS[form.dataset.call](values);
      } catch (error) {
        show("Not sent", error.message);
        return;
      }
      makeCall(request);
    });
  }
}

// Proof of key possession for registering an application or agent. The private key is not extractable.
let proofKeys = null;

const base64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const encodeSegment = (value) => base64url(new TextEncoder().encode(JSON.stringify(value)));

async function generateKey() {
  $("key-proof").textContent = "";
  proofKeys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", proofKeys.publicKey);
  $("public-jwk").textContent = JSON.stringify({ kty, crv, x, y });
}

async function platformDid() {
  const call = { target: "identity", method: "GET", path: "/.well-known/did.json", body: null, as: null };
  const { resp, data } = await fetchJson("/api/call", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(call),
  });
  if (!resp.ok || data.status !== 200) throw new Error("the platform DID could not be fetched");
  return data.body.id;
}

async function signKeyProof(owner, purpose) {
  if (!proofKeys) throw new Error("generate a key pair first");
  const header = { alg: "ES256", typ: "aalai-key-proof+jwt" };
  const payload = { aud: await platformDid(), sub: owner, purpose, iat: Math.floor(Date.now() / 1000) };
  const input = `${encodeSegment(header)}.${encodeSegment(payload)}`;
  // WebCrypto's ECDSA signature is the raw r||s that a JWS carries.
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, proofKeys.privateKey, new TextEncoder().encode(input));
  return `${input}.${base64url(signature)}`;
}

function setUpKeyProof() {
  const form = $("key-proof-form");
  const failed = (error) => show("No key proof", String(error));
  $("generate-key").addEventListener("click", () => generateKey().catch(failed));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    $("key-proof").textContent = "";
    signKeyProof(form.elements.owner.value.trim(), form.elements.purpose.value)
      .then((proof) => { $("key-proof").textContent = proof; })
      .catch(failed);
  });
}

function setUpExamples() {
  const examples = [["mobile", "+91 98765 43210"], ["mobile", "09876543210"], ["mobile", "0091-98765-43210"],
                    ["email", "User@Example.COM "]];
  const form = $("lookup-form");
  $("examples").append(...examples.map(([type, value]) => {
    const button = element("button", value, "example");
    button.type = "button";
    button.addEventListener("click", () => {
      form.elements.type.value = type;
      form.elements.value.value = value;
    });
    return button;
  }));
}

async function setUpSelects() {
  const { data } = await fetchJson("/api/services");
  const names = data.map((service) => service.name);
  $("act-as").append(new Option("(no token)", NO_TOKEN), ...names.map((name) => new Option(name, name)));
  $("act-as").value = "authentication";
  $("target").append(new Option("(each section's own)", OWN_TARGET), ...names.map((name) => new Option(name, name)));
  const version = await fetchJson("/api/version");
  $("version").textContent = `platform ${version.data.platform}`;
}

setUpTabs();
setUpForms();
setUpExamples();
setUpKeyProof();
$("check-health").addEventListener("click", checkHealth);
setUpSelects().catch((error) => show("The console did not answer", String(error)));
