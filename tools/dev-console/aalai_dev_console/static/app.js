"use strict";

// Everything typed or received stays in page memory: nothing is put in the URL or in browser
// storage. Responses are shown with textContent only, so a body can never inject markup.

const OWN_TARGET = "";
const NO_TOKEN = "";
const HISTORY_LIMIT = 50;
const callHistory = [];
const deviceTokens = new Map(); // AALAI ID -> device token

// The signed-in person, as an AALAI app would hold them: in variables of this page and nowhere else.
const person = { accessToken: null, refreshToken: null, aalaiId: null };
const CONSOLE_DEVICE = { name: "AALAI Dev Console", platform: "web" };
let consoleDeviceToken = null; // given at the first sign-in, so later ones come from a known device
let registrationToken = null;
let mfaToken = null; // between a code that asked for a second factor and the answer to it
let qrSession = null; // the browser side's QR session ({id, pollSecret}), from showing the code to the poll

const $ = (id) => document.getElementById(id);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const segment = (value) => encodeURIComponent(value.trim());
const lines = (text) => text.split("\n").map((line) => line.trim()).filter(Boolean);

function parsedJson(text, name) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${name} must be JSON`);
  }
}

// A call of the signed-in person: through the gateway, with their access token.
const mine = (method, path, body) => ({ target: "gateway", method, path, body, bearer: true });
const errorCode = (body) => (body && typeof body === "object" && body.error ? body.error.code : null);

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
  myProfile: () => mine("GET", "/v1/identity/me"),
  myAccount: () => mine("GET", "/v1/users/me"),
  editAccount: (f) => {
    const body = {};
    if (f.clear_name) body.display_name = null;
    else if (f.display_name) body.display_name = f.display_name;
    if (f.preferred_language.trim()) body.preferred_language = f.preferred_language.trim();
    return mine("PATCH", "/v1/users/me", body);
  },
  editPreferences: (f) => {
    const body = {};
    if (f.channels.trim()) body.channels = f.channels.split(/[\s,]+/).filter(Boolean);
    const [start, end, timezone] = [f.quiet_start, f.quiet_end, f.timezone].map((value) => value.trim());
    if (f.quiet_off) body.quiet_hours = null;
    else if (start || end || timezone) body.quiet_hours = { start, end, timezone };
    if (f.opt_outs) body.notification_opt_outs = f.opt_outs === "none" ? [] : f.opt_outs.split(",");
    return mine("PATCH", "/v1/users/me/preferences", body);
  },
  addDependent: (f) => {
    const body = {
      display_name: f.display_name,
      guardian_evidence: {
        method: f.evidence_method.trim(), adult: Boolean(f.evidence_adult), guardian: Boolean(f.evidence_guardian),
      },
    };
    if (f.preferred_language.trim()) body.preferred_language = f.preferred_language.trim();
    return mine("POST", "/v1/users/me/dependents", body);
  },
  myDependents: () => mine("GET", "/v1/users/me/dependents"),
  editDependent: (f) => {
    const body = {};
    if (f.display_name) body.display_name = f.display_name;
    if (f.preferred_language.trim()) body.preferred_language = f.preferred_language.trim();
    return mine("PATCH", `/v1/users/me/dependents/${segment(f.link_id)}`, body);
  },
  inviteDelegate: () => mine("POST", "/v1/users/me/delegations", {}),
  // The code goes in the body: paths are logged on their way.
  acceptDelegation: (f) => mine("POST", "/v1/users/me/delegations:accept", { invite_code: f.invite_code.trim() }),
  myDelegations: () => mine("GET", "/v1/users/me/delegations"),
  endDelegation: (f) => mine("DELETE", `/v1/users/me/delegations/${segment(f.id)}`),
  recordSection: (f) => ({
    target: "user-profile", method: "PUT", path: "/internal/v1/vault-sections",
    body: { identity_id: f.identity_id.trim(), section: f.section, version: Number(f.version) },
  }),
  removeIdentifier: (f) => mine("DELETE", `/v1/auth/identifiers/${segment(f.id)}`),
  myDevices: () => mine("GET", "/v1/identity/me/devices"),
  removeDevice: (f) => mine("DELETE", `/v1/identity/me/devices/${segment(f.id)}`),
  myCredentials: () => mine("GET", "/v1/identity/me/credentials"),
  myCard: () => mine("GET", "/v1/identity/me/card"),
  registerApplication: (f) => {
    const body = { name: f.name, client_type: f.client_type, redirect_uris: lines(f.redirect_uris) };
    if (f.jwk.trim()) body.jwk = parsedJson(f.jwk, "the public JWK");
    if (f.key_proof.trim()) body.key_proof = f.key_proof.trim();
    return mine("POST", "/v1/applications", body);
  },
  myApplications: (f) => mine("GET", f.id.trim() ? `/v1/applications/${segment(f.id)}` : "/v1/applications"),
  registerAgent: (f) => mine("POST", "/v1/agents", {
    name: f.name, description: f.description, signing_jwk: parsedJson(f.signing_jwk, "the signing JWK"),
    encryption_jwk: parsedJson(f.encryption_jwk, "the encryption JWK"), key_proof: f.key_proof.trim(),
  }),
  myAgents: (f) => mine("GET", f.id.trim() ? `/v1/agents/${segment(f.id)}` : "/v1/agents"),
  mySessions: () => mine("GET", "/v1/auth/sessions"),
  revokeSession: (f) => mine("DELETE", `/v1/auth/sessions/${segment(f.id)}`),
  revokeOtherSessions: () => mine("POST", "/v1/auth/sessions:revoke-all", { except_current: true }),
  logout: () => ({ ...mine("POST", "/v1/auth/logout"), remember: () => signedOut() }),
  myAuthenticators: () => mine("GET", "/v1/auth/authenticators"),
  deletePasskey: (f) => mine("DELETE", `/v1/auth/authenticators/${segment(f.id)}`),
  enrollTotp: () => ({
    ...mine("POST", "/v1/auth/totp/enroll"),
    remember: (reply) => {
      $("totp-secret").textContent = reply.secret;
      $("totp-uri").textContent = reply.otpauth_uri;
    },
  }),
  confirmTotp: (f) => mine("POST", "/v1/auth/totp/confirm", { code: f.code.trim() }),
  recoveryCodes: () => ({
    ...mine("POST", "/v1/auth/recovery-codes"),
    remember: (reply) => { $("recovery-codes").textContent = reply.codes.join("\n"); },
  }),
  removeTotp: (f) => mine("DELETE", `/v1/auth/authenticators/${segment(f.id)}`),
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

// Sends one call through the console; the service's answer ({status, body}), or null if there was none.
// ``edge`` calls (signing in) and ``bearer`` calls always go to the gateway. ``bearer: true`` sends the signed-in
// person's own token; a string sends that token (an application's, from the OIDC tab). ``form`` is sent
// form-encoded instead of a JSON body, as the OAuth token endpoint takes it. ``quiet`` (the live checks) goes to the
// request's own target as its own ``caller``, whatever the selects say, and is neither shown nor kept in the history:
// its reply ({status, body, elapsed_ms}) is returned to the caller alone, also when the console did not forward it.
async function makeCall(request) {
  const bearer = request.bearer === true ? person.accessToken : request.bearer;
  if (request.bearer && !bearer) {
    show("Not sent", "Sign in first (the Sign in tab)");
    return null;
  }
  const chosen = request.quiet ? "" : $("target").value;
  const target = (request.edge || request.bearer) ? "gateway" : (chosen || request.target);
  // The gateway is the public edge: no service token ever goes through it.
  const actAs = target === "gateway" ? NO_TOKEN : (request.quiet ? request.caller : $("act-as").value);
  const call = { target, method: request.method, path: request.path, body: request.body ?? null,
                 as: actAs || null };
  if (request.form) call.form = request.form;
  if (bearer) call.bearer = bearer;
  const entry = { method: call.method, target, path: call.path, status: "failed", summary: "", body: null };
  let reply = null;
  let unforwarded = { status: null, body: null }; // for a quiet call that no service answered
  try {
    const { resp, data } = await fetchJson("/api/call", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(call),
    });
    if (resp.ok) {
      entry.status = data.status;
      entry.summary = `${data.status} from ${target} in ${data.elapsed_ms} ms`;
      if (data.status === 403 && errorCode(data.body) === "mfa_required") {
        entry.summary += ": mfa_required. This needs a multi-factor session: sign in again with a passkey, or with"
          + " a code and then a TOTP or recovery code";
      } else if (data.status === 403 && errorCode(data.body) === "reauthentication_required") {
        entry.summary += ": reauthentication_required. This session is more than 10 minutes old:"
          + " sign in again to add a first factor";
      }
      entry.body = data.body;
      reply = { status: data.status, body: data.body, elapsed_ms: data.elapsed_ms };
      if (data.status < 300 && request.remember) request.remember(data.body);
    } else {
      unforwarded = { status: resp.status, body: data };
      entry.status = resp.status;
      entry.summary = `${resp.status} from the console: the call was not answered by ${target}`;
      entry.body = data;
    }
  } catch (error) {
    entry.summary = "The console did not answer";
    entry.body = String(error);
  }
  if (request.quiet) return reply || unforwarded;
  show(entry.summary, entry.body);
  callHistory.unshift(entry);
  callHistory.length = Math.min(callHistory.length, HISTORY_LIMIT);
  renderHistory();
  return reply;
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

// A service that does not answer is "down", unless FEATURES.md plans it: then it is not built yet, and the
// plan that builds it is named. As text, like everything read from the console.
function healthCell(service, plans) {
  if (service.healthy) return element("td", "up", "up");
  if (plans.has(service.name)) return element("td", `not built yet (${plans.get(service.name)})`, "planned");
  return element("td", "down", "down");
}

async function checkHealth() {
  try {
    const [services, versions, features] = await Promise.all(
      [fetchJson("/api/services"), fetchJson("/api/version"), fetchJson("/api/features")]);
    $("versions").textContent = `Platform ${versions.data.platform}, console ${versions.data.console}`;
    const plans = new Map(features.resp.ok ? features.data.planned.map((row) => [row.name, row.plan]) : []);
    $("health").replaceChildren(...services.data.map((service) => {
      const row = element("tr");
      row.append(element("td", service.name), element("td", service.url), healthCell(service, plans));
      return row;
    }));
  } catch (error) {
    $("versions").textContent = `The console did not answer: ${error}`;
  }
}

const tabs = { sections: [], buttons: [] };

function openTab(chosen) {
  tabs.sections.forEach((section, i) => {
    section.hidden = section !== chosen;
    tabs.buttons[i].classList.toggle("active", section === chosen);
  });
}

function setUpTabs() {
  tabs.sections = [...document.querySelectorAll("section[data-title]")];
  tabs.buttons = tabs.sections.map((section) => {
    const button = element("button", section.dataset.title);
    button.type = "button";
    button.disabled = "needsSignIn" in section.dataset;
    button.addEventListener("click", () => openTab(section));
    return button;
  });
  $("tabs").append(...tabs.buttons);
  openTab(tabs.sections[0]);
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

// Signing in: send a code, read it from the dev inbox, verify it, and register if there is no account.

function tokenSubject(accessToken) {
  // For display only: the services verify the token; this page just reads whose it is.
  const payload = accessToken.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(payload)).sub;
}

function renderPerson() {
  const signedIn = Boolean(person.accessToken);
  $("signed-in").hidden = !signedIn;
  $("signed-in-id").textContent = person.aalaiId || "";
  tabs.sections.forEach((section, i) => {
    if (!("needsSignIn" in section.dataset)) return;
    tabs.buttons[i].disabled = !signedIn;
    if (!signedIn && !section.hidden) openTab(tabs.sections.find((s) => s.dataset.title === "Sign in"));
  });
}

function endMfaStep() {
  mfaToken = null;
  $("mfa-verify-form").hidden = true;
}

function signedIn(tokens, aalaiId) {
  person.accessToken = tokens.access_token;
  person.refreshToken = tokens.refresh_token;
  person.aalaiId = aalaiId || tokenSubject(tokens.access_token);
  if (tokens.device_token) consoleDeviceToken = tokens.device_token;
  registrationToken = null;
  $("register-form").hidden = true;
  endMfaStep();
  renderPerson();
}

function signedOut() {
  person.accessToken = person.refreshToken = person.aalaiId = null;
  for (const id of ["totp-secret", "totp-uri", "recovery-codes"]) $(id).textContent = "";
  renderPerson();
}

const consoleDevice = () => (consoleDeviceToken ? { ...CONSOLE_DEVICE, device_token: consoleDeviceToken }
                                                : { ...CONSOLE_DEVICE });
const edge = (path, body) => ({ edge: true, target: "gateway", method: "POST", path, body });

async function sendCode(form, purpose) {
  const channel = form.elements.channel.value;
  const destination = form.elements.destination.value;
  const reply = await makeCall(edge("/v1/auth/otp/send", { channel, destination, purpose }));
  return reply && reply.status === 202 ? reply.body.otp_id : null;
}

async function newestCode(destination) {
  const reply = await makeCall(edge("/v1/auth/dev/inbox", { destination }));
  return reply && reply.status === 200 && reply.body.codes.length ? reply.body.codes[0].code : null;
}

async function verifyCode(otpId, code) {
  const reply = await makeCall(edge("/v1/auth/otp/verify", { otp_id: otpId, code, device: consoleDevice() }));
  if (!reply || reply.status !== 200) return;
  if (reply.body.status === "registration_required") {
    registrationToken = reply.body.registration_token;
    $("register-form").hidden = false;
  } else if (reply.body.status === "mfa_required") {
    mfaToken = reply.body.mfa_token;
    $("mfa-verify-form").hidden = false;
  } else {
    signedIn(reply.body);
    // Someone holding a passkey but no TOTP: beside the session, an MFA token for recovery only.
    if (reply.body.mfa_token) mfaToken = reply.body.mfa_token;
  }
}

// The device and the refresh delivery are those of the code's verify: the MFA token carries them.
async function verifySecondFactor(method, code) {
  if (!mfaToken) {
    show("Not sent", "Verify a code first (step 3)");
    return;
  }
  const reply = await makeCall(edge("/v1/auth/mfa/verify", { mfa_token: mfaToken, method, code }));
  if (reply && reply.status === 200) signedIn(reply.body);
  // The step has ended (expired, used up, or the account cannot sign in): it starts again with a new code.
  else if (reply && ["invalid_mfa_token", "account_unavailable"].includes(errorCode(reply.body))) endMfaStep();
}

async function register(acceptTerms) {
  const body = { registration_token: registrationToken, accept_terms: acceptTerms, device: consoleDevice() };
  const reply = await makeCall(edge("/v1/users/register", body));
  if (reply && reply.status === 201) {
    signedIn(reply.body, reply.body.aalai_id);
  } else if (reply && reply.status !== 422) { // anything but unaccepted terms has spent the token
    registrationToken = null;
    $("register-form").hidden = true;
  }
}

async function refreshTokens() {
  const reply = await makeCall(edge("/v1/auth/token", { refresh_token: person.refreshToken }));
  if (reply && reply.status === 200) signedIn(reply.body, person.aalaiId);
  else if (reply && reply.status === 401) signedOut(); // the session has ended
}

async function signOut() {
  const reply = await makeCall(mine("POST", "/v1/auth/logout"));
  if (reply && (reply.status === 204 || reply.status === 401)) signedOut();
}

function onSubmit(id, handler) {
  $(id).addEventListener("submit", (event) => {
    event.preventDefault();
    handler(event.target.elements);
  });
}

function setUpSignIn() {
  const sendForm = $("otp-send-form");
  const inbox = $("otp-inbox-form").elements;
  const verify = $("otp-verify-form").elements;
  onSubmit("otp-send-form", async () => {
    const otpId = await sendCode(sendForm, "signin");
    if (!otpId) return;
    verify.otp_id.value = otpId;
    verify.code.value = "";
    inbox.destination.value = sendForm.elements.destination.value;
  });
  onSubmit("otp-inbox-form", async (fields) => {
    const code = await newestCode(fields.destination.value);
    if (code) verify.code.value = code;
  });
  onSubmit("otp-verify-form", (fields) => verifyCode(fields.otp_id.value.trim(), fields.code.value.trim()));
  onSubmit("register-form", (fields) => register(fields.accept_terms.checked));
  onSubmit("mfa-verify-form", (fields) => verifySecondFactor(fields.method.value, fields.code.value.trim()));
  $("refresh-session").addEventListener("click", refreshTokens);
  $("sign-out").addEventListener("click", signOut);

  const add = $("add-identifier-form");
  $("add-identifier-send").addEventListener("click", async () => {
    if (!person.accessToken) {
      show("Not sent", "Sign in first (the Sign in tab)");
      return;
    }
    const otpId = await sendCode(add, "add_identifier");
    if (!otpId) return;
    add.elements.otp_id.value = otpId;
    add.elements.code.value = (await newestCode(add.elements.destination.value)) || "";
  });
  onSubmit("add-identifier-form", (fields) => makeCall(mine("POST", "/v1/auth/identifiers", {
    otp_id: fields.otp_id.value.trim(), code: fields.code.value.trim(),
  })));
}

// Passkeys: the browser's WebAuthn with the server's options. Binary fields travel as base64url both ways.

const fromBase64url = (text) => {
  const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4)), (c) => c.charCodeAt(0));
};
const withBinaryIds = (descriptors) => (descriptors || []).map((d) => ({ ...d, id: fromBase64url(d.id) }));

const creationOptions = (options) => ({
  ...options, challenge: fromBase64url(options.challenge),
  user: { ...options.user, id: fromBase64url(options.user.id) }, excludeCredentials: withBinaryIds(options.excludeCredentials),
});
const requestOptions = (options) => ({
  ...options, challenge: fromBase64url(options.challenge), allowCredentials: withBinaryIds(options.allowCredentials),
});

// A new credential (create) or an assertion (get), as the JSON the server reads.
function credentialJson(credential) {
  const { response } = credential;
  const json = {
    id: credential.id, rawId: base64url(credential.rawId), type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: { clientDataJSON: base64url(response.clientDataJSON) },
  };
  if (response.attestationObject) {
    json.response.attestationObject = base64url(response.attestationObject);
    json.response.transports = response.getTransports ? response.getTransports() : [];
  } else {
    json.response.authenticatorData = base64url(response.authenticatorData);
    json.response.signature = base64url(response.signature);
    if (response.userHandle) json.response.userHandle = base64url(response.userHandle);
  }
  return json;
}

function passkeysReachable() {
  if (location.hostname !== "localhost") {
    show("Not sent", "Passkeys work only with this console opened at localhost:3199: their domain is localhost");
    return false;
  }
  if (!window.PublicKeyCredential) {
    show("Not sent", "This browser does not offer passkeys (WebAuthn)");
    return false;
  }
  return true;
}

async function registerPasskey(name) {
  if (!passkeysReachable()) return;
  const reply = await makeCall(mine("POST", "/v1/auth/passkeys/register/options"));
  if (!reply || reply.status !== 200) return;
  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey: creationOptions(reply.body) });
  } catch (error) {
    show("No passkey made", String(error));
    return;
  }
  const body = { credential: credentialJson(credential) };
  if (name.trim()) body.name = name.trim();
  await makeCall(mine("POST", "/v1/auth/passkeys/register/verify", body));
}

async function signInWithPasskey() {
  if (!passkeysReachable()) return;
  const reply = await makeCall(edge("/v1/auth/passkeys/login/options", null));
  if (!reply || reply.status !== 200) return;
  let assertion;
  try {
    assertion = await navigator.credentials.get({ publicKey: requestOptions(reply.body.options) });
  } catch (error) {
    show("No passkey used", String(error));
    return;
  }
  const verified = await makeCall(edge("/v1/auth/passkeys/login/verify", {
    challenge_id: reply.body.challenge_id, credential: credentialJson(assertion), device: consoleDevice(),
  }));
  if (verified && verified.status === 200) signedIn(verified.body);
}

function setUpPasskeys() {
  $("passkey-host").hidden = location.hostname === "localhost";
  onSubmit("passkey-login-form", () => signInWithPasskey());
  onSubmit("passkey-register-form", (fields) => registerPasskey(fields.name.value));
}

// QR login: the browser's side shows a QR code (as its text) and polls; the signed-in approver answers it.

function endQrSession() {
  qrSession = null;
  $("qr-session-id").textContent = "";
  $("qr-payload").textContent = "";
}

async function showQrCode(clientId) {
  const reply = await makeCall(edge("/v1/auth/qr/session", clientId ? { client_id: clientId } : null));
  if (!reply || reply.status !== 201) return;
  qrSession = { id: reply.body.qr_session_id, pollSecret: reply.body.poll_secret };
  $("qr-session-id").textContent = reply.body.qr_session_id;
  $("qr-payload").textContent = reply.body.qr_payload;
}

async function pollQrSession() {
  if (!qrSession) {
    show("Not sent", "Show a QR code first (step 1)");
    return;
  }
  const body = { qr_session_id: qrSession.id, poll_secret: qrSession.pollSecret };
  const reply = await makeCall(edge("/v1/auth/qr/poll", body));
  if (reply && reply.status === 200 && reply.body.status === "approved") {
    endQrSession();
    signedIn(reply.body);
  } else if (reply && [404, 410].includes(reply.status)) {
    endQrSession(); // expired or used up: a new QR code starts again
  }
}

function setUpQrLogin() {
  const answer = $("qr-answer-form").elements;
  const payload = () => answer.qr_payload.value.trim();
  onSubmit("qr-create-form", (fields) => showQrCode(fields.client_id.value.trim()));
  $("qr-use-payload").addEventListener("click", () => { answer.qr_payload.value = $("qr-payload").textContent; });
  onSubmit("qr-answer-form", () => makeCall(mine("POST", "/v1/auth/qr/inspect", { qr_payload: payload() })));
  for (const [id, decision] of [["qr-approve", "approve"], ["qr-deny", "deny"]]) {
    $(id).addEventListener("click",
      () => makeCall(mine("POST", "/v1/auth/qr/approve", { qr_payload: payload(), decision })));
  }
  onSubmit("qr-poll-form", () => pollQrSession());
}

// Recovery: with a recovery code, or through a second channel (the MFA token of a sign-in with a code, and a
// code for recovery sent with it to another identifier). Either signs in, in place of whoever was signed in.

async function recoverWithCode(fields) {
  const body = {
    identifier: { type: fields.channel.value, value: fields.value.value },
    recovery_code: fields.recovery_code.value.trim(), device: consoleDevice(),
  };
  const reply = await makeCall(edge("/v1/auth/recovery/verify", body));
  if (reply && reply.status === 200) signedIn(reply.body);
}

function needsMfaToken() {
  if (mfaToken) return false;
  show("Not sent", "Sign in with a code first (the Sign in tab, steps 1 to 3): its MFA token proves the first channel");
  return true;
}

async function sendRecoveryCode(form, verify) {
  if (needsMfaToken()) return;
  const channel = form.elements.channel.value;
  const destination = form.elements.destination.value;
  const body = { channel, destination, purpose: "recovery", mfa_token: mfaToken };
  const reply = await makeCall(edge("/v1/auth/otp/send", body));
  if (!reply || reply.status !== 202) return;
  verify.otp_id.value = reply.body.otp_id;
  verify.code.value = (await newestCode(destination)) || "";
}

// The device and the refresh delivery are those of the sign-in's verify: the MFA token carries them.
async function recoverThroughSecondChannel(fields) {
  if (needsMfaToken()) return;
  const body = { mfa_token: mfaToken, otp_id: fields.otp_id.value.trim(), code: fields.code.value.trim() };
  const reply = await makeCall(edge("/v1/auth/recovery/verify", body));
  if (reply && reply.status === 200) signedIn(reply.body); // which ends the MFA step too
}

function setUpRecovery() {
  const verify = $("recovery-verify-form").elements;
  onSubmit("recovery-code-form", (fields) => recoverWithCode(fields));
  onSubmit("recovery-send-form", () => sendRecoveryCode($("recovery-send-form"), verify));
  onSubmit("recovery-verify-form", (fields) => recoverThroughSecondChannel(fields));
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
setUpSignIn();
setUpPasskeys();
setUpQrLogin();
setUpRecovery();
$("check-health").addEventListener("click", checkHealth);
setUpSelects().catch((error) => show("The console did not answer", String(error)));
