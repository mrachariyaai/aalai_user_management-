"use strict";

// The OIDC tab: a third-party application signing a person in with AALAI (authorization code with PKCE), and an
// agent getting a token for itself (client credentials). It uses app.js's helpers (makeCall, mine, show, onSubmit,
// base64url, encodeSegment, proofKeys). Like the rest of the page, it keeps everything in page memory and shows
// it with textContent only.

const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CLIENT_ASSERTION_LIFETIME_S = 60; // AALAI takes at most five minutes

let oidcFlow = null; // {verifier, challenge, state, nonce} from step 1; client_id and redirect_uri from step 2
let oidcTokens = null; // the application's tokens from step 3

const randomString = (bytes) => base64url(crypto.getRandomValues(new Uint8Array(bytes)));

function decodedClaims(jwt) {
  // For display only: the signature is not checked here.
  const payload = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(payload), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function makePkcePair() {
  const verifier = randomString(32); // 43 characters, as RFC 7636 asks at least
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  oidcFlow = { verifier, challenge: base64url(digest), state: randomString(16), nonce: randomString(16) };
  oidcTokens = null;
  $("oidc-verifier").textContent = verifier;
  $("oidc-challenge").textContent = oidcFlow.challenge;
  for (const id of ["oidc-redirect-to", "oidc-id-token-claims", "oidc-userinfo"]) $(id).textContent = "";
}

async function authorize(fields) {
  if (!oidcFlow) {
    show("Not sent", "Make a PKCE pair first (step 1)");
    return;
  }
  $("oidc-redirect-to").textContent = "";
  const clientId = fields.client_id.value.trim();
  const redirectUri = fields.redirect_uri.value.trim();
  const reply = await makeCall(mine("POST", "/v1/oauth/authorize", {
    client_id: clientId, redirect_uri: redirectUri, response_type: "code", scope: fields.scope.value.trim(),
    state: oidcFlow.state, nonce: oidcFlow.nonce,
    code_challenge: oidcFlow.challenge, code_challenge_method: "S256",
  }));
  if (!reply || reply.status !== 200) return;
  const redirectTo = reply.body.redirect_to;
  $("oidc-redirect-to").textContent = redirectTo;
  const query = new URL(redirectTo).searchParams;
  if (query.get("state") !== oidcFlow.state) {
    show("Not used", "The redirect's state is not the one this page sent");
    return;
  }
  Object.assign(oidcFlow, { clientId, redirectUri });
  $("oidc-exchange-form").elements.code.value = query.get("code") || "";
}

async function platformIssuer() {
  const call = { target: "gateway", method: "GET", path: "/.well-known/openid-configuration", body: null, as: null };
  const { resp, data } = await fetchJson("/api/call", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(call),
  });
  if (!resp.ok || data.status !== 200) throw new Error("the OpenID discovery document could not be fetched");
  return data.body.issuer;
}

// private_key_jwt (RFC 7523): signed with the key made on the Applications & agents tab, whose private key never
// leaves this page. Its audience is exactly AALAI's issuer identifier, the discovery document's "issuer", as one
// string: AALAI refuses an array, and the token endpoint's URL.
async function clientAssertion(clientId) {
  if (!proofKeys) throw new Error("make a key pair first (the Applications & agents tab)");
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ES256", typ: "JWT" };
  const payload = { iss: clientId, sub: clientId, aud: await platformIssuer(), iat: now,
                    exp: now + CLIENT_ASSERTION_LIFETIME_S, jti: randomString(16) };
  const input = `${encodeSegment(header)}.${encodeSegment(payload)}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, proofKeys.privateKey, new TextEncoder().encode(input));
  return { client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: `${input}.${base64url(signature)}` };
}

// The token endpoint takes a form-encoded body, not JSON.
const tokenCall = (fields) => ({ edge: true, target: "gateway", method: "POST", path: "/v1/oauth/token",
                                 form: fields });

async function exchangeCode(fields) {
  if (!oidcFlow || !oidcFlow.clientId) {
    show("Not sent", "Authorize first (step 2)");
    return;
  }
  for (const id of ["oidc-id-token-claims", "oidc-userinfo"]) $(id).textContent = "";
  const form = {
    grant_type: "authorization_code", code: fields.code.value.trim(), redirect_uri: oidcFlow.redirectUri,
    client_id: oidcFlow.clientId, code_verifier: oidcFlow.verifier,
  };
  if (fields.auth.value === "private_key_jwt") Object.assign(form, await clientAssertion(oidcFlow.clientId));
  const reply = await makeCall(tokenCall(form));
  if (!reply || reply.status !== 200) return;
  oidcTokens = { accessToken: reply.body.access_token };
  const claims = decodedClaims(reply.body.id_token);
  const nonce = claims.nonce === oidcFlow.nonce ? "matches the one sent" : "does not match the one sent";
  $("oidc-id-token-claims").textContent = `${JSON.stringify(claims, null, 2)}\n\nnonce ${nonce}`;
}

async function userinfo() {
  if (!oidcTokens) {
    show("Not sent", "Exchange a code first (step 3)");
    return;
  }
  $("oidc-userinfo").textContent = "";
  const reply = await makeCall({ target: "gateway", method: "GET", path: "/v1/oauth/userinfo",
                                 bearer: oidcTokens.accessToken });
  if (reply && reply.status === 200) $("oidc-userinfo").textContent = JSON.stringify(reply.body, null, 2);
}

async function clientCredentials(fields) {
  const clientId = fields.client_id.value.trim();
  await makeCall(tokenCall({ grant_type: "client_credentials", ...(await clientAssertion(clientId)) }));
}

function setUpOidc() {
  const failed = (error) => show("Not sent", String(error));
  const run = (handler) => (fields) => handler(fields).catch(failed);
  onSubmit("oidc-pkce-form", run(makePkcePair));
  onSubmit("oidc-authorize-form", run(authorize));
  onSubmit("oidc-exchange-form", run(exchangeCode));
  $("oidc-userinfo-button").addEventListener("click", () => userinfo().catch(failed));
  onSubmit("oidc-client-credentials-form", run(clientCredentials));
}

setUpOidc();
