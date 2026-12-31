"use strict";

// The "What's built" tab: what FEATURES.md says was delivered, and live checks that show it works. It uses app.js's
// helpers (element, makeCall, fetchJson, errorCode, CONSOLE_DEVICE). A run's tokens live in local variables of that
// run only: its calls are ``quiet``, so no reply is shown or kept in the history. Every value is set as textContent.

const MARKS = { pass: "✅", fail: "❌", skipped: "⏭", planned: "⏭" };
const CODE_LIMIT_HINT = "Too many one-time codes from this address. Wait a few minutes and run again.";
const built = { platform: "?", delivered: null, lastRun: "not run yet", planned: new Set() };

function tableRow(cells, tag = "td") {
  const row = element("tr");
  row.append(...cells.map((cell) => element(tag, cell)));
  return row;
}

function renderSummary() {
  const delivered = built.delivered === null ? "features unknown" : `${built.delivered} features delivered`;
  $("built-summary").textContent = `Platform ${built.platform} · ${delivered} · live checks: ${built.lastRun}`;
}

function featureItem(item) {
  const node = element("li", undefined, item.planned ? "planned" : "");
  for (const version of [item.component_version, item.platform_version]) {
    if (version) node.append(element("span", version, "label"));
  }
  if (item.planned && !item.component_version) node.append(element("span", "planned", "label"));
  node.append(element("span", item.text));
  if (item.children.length) {
    const list = element("ul");
    list.append(...item.children.map(featureItem));
    node.append(list);
  }
  return node;
}

async function loadBuilt() {
  const version = await fetchJson("/api/version");
  built.platform = version.data.platform;
  renderSummary();
  const { resp, data } = await fetchJson("/api/features");
  if (!resp.ok) {
    $("built-features").textContent = `The feature list cannot be shown (${errorCode(data) || resp.status})`;
    renderSummary();
    return;
  }
  $("built-components").replaceChildren(tableRow(["Component", "Feature", "Version", "Status"], "th"),
    ...data.components.map((row) => tableRow([row.name, row.feature, row.version, row.status])));
  $("built-planned").replaceChildren(tableRow(["Component", "Feature", "Plan"], "th"),
    ...data.planned.map((row) => tableRow([row.name, row.feature, row.plan])));
  $("built-features").replaceChildren(...data.sections.flatMap((section) => {
    const list = element("ul");
    list.append(...section.entries.map(featureItem));
    return [element("h2", section.title), list];
  }));
  built.planned = new Set(data.planned.map((row) => row.name));
  built.delivered = data.sections.flatMap((section) => section.entries).filter((entry) => !entry.planned).length;
  renderSummary();
}

// One row of the results. ``result``: {state: "pass" | "fail" | "skipped" | "planned", status, ms, note}. A planned
// row looks skipped and is left out of the counts.
function addResult(tally, name, result) {
  tally[result.state] += 1;
  const row = tableRow([MARKS[result.state], name, String(result.status ?? "—"),
                        result.ms === undefined ? "—" : `${result.ms} ms`, result.note || ""]);
  row.className = result.state === "planned" ? "skipped" : result.state;
  $("check-results").append(row);
}

// One check: ``steps`` makes the calls through ``send`` and returns {passed, note}. The row shows the last call's
// status and the time of all of them; a failure shows the response's error code, with its hint from ``hints`` if
// there is one. Nothing thrown stops the run.
async function check(tally, name, steps, hints = {}) {
  const started = performance.now();
  let last = { status: null, body: null };
  const send = async (request) => {
    last = await makeCall({ ...request, quiet: true });
    return last;
  };
  let outcome;
  try {
    outcome = await steps(send);
  } catch {
    outcome = { passed: false };
  }
  let note = outcome.note;
  if (!outcome.passed) {
    note = errorCode(last.body) || outcome.note || (last.status === null ? "no_answer" : "unexpected_response");
    if (hints[note]) note = `${note}: ${hints[note]}`;
  }
  addResult(tally, name, {
    state: outcome.passed ? "pass" : "fail", status: last.status, ms: Math.round(performance.now() - started), note,
  });
}

// A check of one call: it passes when the status is ``status`` and ``holds`` accepts the body.
const single = (tally, name, request, status, holds = () => true, note = () => "") =>
  check(tally, name, async (send) => {
    const reply = await send(request);
    const passed = reply.status === status && Boolean(holds(reply.body));
    return { passed, note: passed ? note(reply.body) : "" };
  });

const atGateway = (path) => ({ edge: true, target: "gateway", method: "GET", path });
const post = (path, body) => ({ edge: true, target: "gateway", method: "POST", path, body });
const signedCall = (token, method, path, body) => ({ target: "gateway", method, path, body, bearer: token });

async function checkServices(tally) {
  const started = performance.now();
  try {
    const { resp, data } = await fetchJson("/api/services");
    if (!resp.ok) throw new Error("no service list");
    const ms = Math.round(performance.now() - started);
    for (const service of data) {
      // The directory also lists services still to be built (FEATURES.md, "Planned components").
      let result = { state: "fail", ms, note: "service_down" };
      if (built.planned.has(service.name)) result = { state: "planned", note: "planned" };
      else if (service.healthy) result = { state: "pass", status: 200, ms };
      addResult(tally, `Service ${service.name} is up`, result);
    }
  } catch {
    addResult(tally, "Services are up", { state: "fail", note: "no_answer" });
  }
}

// Signs a new test person in with a one-time code, as the Sign in tab does; their tokens, or null.
async function checkSignIn(tally) {
  let tokens = null;
  await check(tally, "Sign in by one-time code (new test person)", async (send) => {
    const random = Array.from(crypto.getRandomValues(new Uint8Array(8)),
                              (byte) => byte.toString(16).padStart(2, "0")).join("");
    const destination = `check-${random}@example.test`;
    const device = { ...CONSOLE_DEVICE };
    const sent = await send(post("/v1/auth/otp/send", { channel: "email", destination, purpose: "signin" }));
    if (sent.status !== 202) return { passed: false };
    const inbox = await send(post("/v1/auth/dev/inbox", { destination }));
    if (inbox.status !== 200 || !inbox.body.codes.length) return { passed: false, note: "no_code_in_dev_inbox" };
    const newest = inbox.body.codes[0];
    const code = typeof newest === "string" ? newest : newest.code;
    const verified = await send(post("/v1/auth/otp/verify", { otp_id: sent.body.otp_id, code, device }));
    if (verified.status !== 200 || verified.body.status !== "registration_required") return { passed: false };
    const registered = await send(post("/v1/users/register", {
      registration_token: verified.body.registration_token, accept_terms: true, device,
    }));
    if (registered.status !== 201 || !registered.body.access_token) return { passed: false };
    tokens = registered.body;
    return { passed: true, note: "registered, access token received" };
  }, { rate_limited: CODE_LIMIT_HINT });
  return tokens;
}

async function checkSignedIn(tally, tokens) {
  let accessToken = tokens && tokens.access_token;
  // A check that needs the session: skipped when sign-in failed.
  const needsSession = async (name, run) => {
    if (tokens) await run(name);
    else addResult(tally, name, { state: "skipped", note: "skipped: sign-in failed" });
  };
  const get = (path) => signedCall(accessToken, "GET", path);

  await needsSession("My profile (GET /v1/identity/me)",
    (name) => single(tally, name, get("/v1/identity/me"), 200));
  await needsSession("My verifiable credentials",
    (name) => single(tally, name, get("/v1/identity/me/credentials"), 200));
  await needsSession("My digital identity card",
    (name) => single(tally, name, get("/v1/identity/me/card"), 200));
  await needsSession("My sessions include this one",
    (name) => single(tally, name, get("/v1/auth/sessions"), 200,
                     (body) => body.some((session) => session.id === tokens.session_id && session.current)));
  await needsSession("Make recovery codes",
    (name) => single(tally, name, signedCall(accessToken, "POST", "/v1/auth/recovery-codes"), 201,
                     (body) => body.codes.length === 10, (body) => `${body.codes.length} codes made (not shown)`));
  await single(tally, "Create a QR login", post("/v1/auth/qr/session", null), 201);
  await needsSession("Refresh the session", (name) => check(tally, name, async (send) => {
    const reply = await send(post("/v1/auth/token", { refresh_token: tokens.refresh_token }));
    const passed = reply.status === 200 && Boolean(reply.body.access_token) && reply.body.access_token !== accessToken;
    if (passed) accessToken = reply.body.access_token;
    return { passed, note: passed ? "new access token received" : "" };
  }));
  await needsSession("My account data (GET /v1/users/me)",
    (name) => single(tally, name, get("/v1/users/me"), 200, (body) => body.aalai_id === tokens.aalai_id));
  await needsSession("Update my preferences (PATCH /v1/users/me/preferences)",
    (name) => single(tally, name, signedCall(accessToken, "PATCH", "/v1/users/me/preferences",
                                             { notification_opt_outs: ["marketing"] }), 200,
                     (body) => body.preferences.notification_opt_outs.includes("marketing")));
  // The code is for the person the adult chooses: this run never reads it, so it is shown nowhere.
  await needsSession("Invite a family delegate, then cancel the invite", (name) => check(tally, name, async (send) => {
    const invited = await send(signedCall(accessToken, "POST", "/v1/users/me/delegations", {}));
    if (invited.status !== 201 || !invited.body.invite_id) return { passed: false };
    const invite = `/v1/users/me/delegations/${encodeURIComponent(invited.body.invite_id)}`;
    const cancelled = await send(signedCall(accessToken, "DELETE", invite));
    const passed = cancelled.status === 204;
    return { passed, note: passed ? "invite made and cancelled, its code not shown" : "" };
  }));
  // The token must work just before signing out, or a refusal afterwards would prove nothing.
  await needsSession("Sign out: the old token is then refused", (name) => check(tally, name, async (send) => {
    const before = await send(get("/v1/identity/me"));
    if (before.status !== 200) return { passed: false, note: "token_refused_before_sign_out" };
    const out = await send(signedCall(accessToken, "POST", "/v1/auth/logout"));
    if (out.status !== 204) return { passed: false, note: "sign_out_failed" };
    const after = await send(get("/v1/identity/me"));
    const passed = after.status === 401;
    return { passed, note: passed ? "old token refused" : "old_token_still_accepted" };
  }));
}

async function runChecks() {
  const tally = { pass: 0, fail: 0, skipped: 0, planned: 0 };
  $("run-checks").disabled = true;
  built.lastRun = "running...";
  renderSummary();
  $("check-results").replaceChildren(tableRow(["", "Check", "HTTP", "Time", "Result"], "th"));
  try {
    await builtLoaded; // it names the planned services
    await checkServices(tally);
    await single(tally, "OpenID discovery document", atGateway("/.well-known/openid-configuration"), 200,
                 (body) => body.issuer);
    await single(tally, "Token signing keys (JWKS)", atGateway("/.well-known/jwks.json"), 200,
                 (body) => body.keys.length >= 1);
    await single(tally, "Platform DID document", atGateway("/.well-known/did.json"), 200);
    await checkSignedIn(tally, await checkSignIn(tally));
    await single(tally, "Audit chain is intact",
                 { target: "audit", caller: "authentication", method: "GET", path: "/internal/v1/audit/verify" }, 200,
                 (body) => body.ok === true && body.personal_ok === true, (body) => `${body.checked} records checked`);
  } finally {
    const total = tally.pass + tally.fail + tally.skipped;
    built.lastRun = `${tally.pass} of ${total} passed on the last run`
      + (tally.skipped ? ` (${tally.skipped} skipped)` : "");
    renderSummary();
    $("run-checks").disabled = false;
  }
}

$("run-checks").addEventListener("click", runChecks);
const builtLoaded = loadBuilt().catch((error) => { $("built-features").textContent = `The console did not answer: ${error}`; });
