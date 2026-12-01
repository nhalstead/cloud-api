"use strict";

/*
 * Spec for POST /webrtc/ice_config (CreateIceCredentials).
 *
 * A signed-in Google account must not be able to mint unlimited Cloudflare
 * TURN credentials on the operator key. These tests fail while each call
 * generates another credential.
 *
 * Required behavior:
 * - No valid session: refuse, and do not call the credential generate endpoint.
 * - Signed-in caller with no owned device, an owned device that is offline, or
 *   another user's device id: refuse, and do not call the generate endpoint.
 * - Caller who owns the device id in the JSON body, while that id is the key
 *   of an activeConnections entry: at most one generate call for that entry.
 *   A second call, including one that wins a parallel burst, must be refused
 *   without another generate call.
 * - Dropping that activeConnections entry ends the allowance. A later entry
 *   for the same device allows one new generate call, and only one.
 * - Another signed-in user with their own online device can mint once.
 * - A generate call uses the operator TURN key, asks for a ttl no longer than
 *   one hour, and the successful response includes the username, credential,
 *   and a turn: URL from that response.
 *
 * An active remote session is an entry in activeConnections, the map
 * registerWebsocketServer fills when a device socket connects.
 *
 * Run:
 *   DATABASE_URL=postgresql://jetkvm:placeholder-db-password@127.0.0.1:5432/jetkvm?schema=public \
 *     npx prisma generate && npx prisma migrate deploy && node --test test/relay-credential-minting.test.js
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { Readable } = require("node:stream");
const https = require("node:https");
const { randomBytes } = require("node:crypto");
const Keygrip = require("keygrip");

process.env.NODE_ENV = "production";
process.env.DATABASE_URL =
  process.env.DATABASE_URL ||
  "postgresql://jetkvm:placeholder-db-password@127.0.0.1:5432/jetkvm?schema=public";
process.env.COOKIE_SECRET = "placeholder-cookie-secret";
process.env.GOOGLE_CLIENT_ID = "placeholder-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "placeholder-google-client-secret";
process.env.CLOUDFLARE_TURN_ID = "placeholder-turn-key-id";
process.env.CLOUDFLARE_TURN_TOKEN = "placeholder-turn-token";
process.env.API_HOSTNAME = "https://cloud.example.test";
process.env.APP_HOSTNAME = "https://app.example.test";
process.env.CORS_ORIGINS = "https://app.example.test";
process.env.ICE_SERVERS = "stun:stun.cloudflare.com:3478";

const REFUSED = new Set([401, 403, 404, 422, 429]);
const mintCalls = [];
const googleDocs = {
  issuer: "https://accounts.google.com",
  authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
  device_authorization_endpoint: "https://oauth2.googleapis.com/device/code",
  token_endpoint: "https://oauth2.googleapis.com/token",
  userinfo_endpoint: "https://openidconnect.googleapis.com/v1/userinfo",
  revocation_endpoint: "https://oauth2.googleapis.com/revoke",
  jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
  response_types_supported: [
    "code",
    "token",
    "id_token",
    "code token",
    "code id_token",
    "token id_token",
    "code token id_token",
    "none",
  ],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"],
  scopes_supported: ["openid", "email", "profile"],
  token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
  claims_supported: [
    "aud",
    "email",
    "email_verified",
    "exp",
    "family_name",
    "given_name",
    "iat",
    "iss",
    "name",
    "picture",
    "sub",
  ],
  code_challenge_methods_supported: ["plain", "S256"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  authorization_response_iss_parameter_supported: true,
};

let publicJwk = null;
let privateKey = null;
let pendingIdToken = null;
let pendingUser = { sub: "", email: "" };

function jsonResponse(statusCode, body) {
  const stream = Readable.from([Buffer.from(JSON.stringify(body))]);
  stream.statusCode = statusCode;
  stream.headers = { "content-type": "application/json" };
  return stream;
}

function requestHref(url) {
  if (typeof url === "string") return url;
  if (url instanceof URL) return url.href;
  if (url && typeof url.href === "string") return url.href;
  return "";
}

function stubbedHttpsRequest(href, callback) {
  const req = new EventEmitter();
  let ended = false;
  req.setHeader = () => {};
  req.removeHeader = () => {};
  req.getHeader = () => undefined;
  req.write = () => {};
  req.setTimeout = () => req;
  req.destroy = () => {};
  req.abort = () => {};
  req.end = () => {
    if (ended) return;
    ended = true;
    const target = new URL(href);
    let response;
    if (target.origin === "https://accounts.google.com" && target.pathname === "/.well-known/openid-configuration") {
      response = jsonResponse(200, googleDocs);
    } else if (href.startsWith(googleDocs.token_endpoint)) {
      response = jsonResponse(200, {
        access_token: "placeholder-access-token",
        id_token: pendingIdToken,
        token_type: "Bearer",
        expires_in: 3600,
      });
    } else if (href.startsWith(googleDocs.userinfo_endpoint)) {
      response = jsonResponse(200, {
        sub: pendingUser.sub,
        email: pendingUser.email,
        picture: "https://example.com/placeholder.png",
      });
    } else if (target.origin === "https://www.googleapis.com" && target.pathname === "/oauth2/v3/certs") {
      response = jsonResponse(200, { keys: [publicJwk] });
    } else {
      response = jsonResponse(404, { error: "unexpected_https_url" });
    }
    if (callback) callback(response);
    process.nextTick(() => req.emit("response", response));
  };
  return req;
}

const originalRequest = https.request;
const originalGet = https.get;
https.request = function request(url, options, callback) {
  const href = requestHref(url);
  if (
    href.startsWith("https://accounts.google.com/") ||
    href.startsWith("https://oauth2.googleapis.com/") ||
    href.startsWith("https://openidconnect.googleapis.com/") ||
    href.startsWith("https://www.googleapis.com/oauth2/v3/certs")
  ) {
    const cb = typeof options === "function" ? options : callback;
    return stubbedHttpsRequest(href, cb);
  }
  return originalRequest.apply(this, arguments);
};
https.get = function get(url, options, callback) {
  const href = requestHref(url);
  if (href.startsWith("https://www.googleapis.com/oauth2/v3/certs")) {
    const cb = typeof options === "function" ? options : callback;
    const req = stubbedHttpsRequest(href, cb);
    req.end();
    return req;
  }
  return originalGet.apply(this, arguments);
};

const originalFetch = global.fetch.bind(global);
global.fetch = async function fetchStub(url, init) {
  const href = requestHref(url) || String(url);
  if (href.startsWith("https://rtc.live.cloudflare.com/")) {
    mintCalls.push({
      url: href,
      method: init && init.method,
      headers: init && init.headers,
      body: init && init.body,
    });
    const n = mintCalls.length;
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: [
            "stun:stun.cloudflare.com:3478",
            "turn:turn.cloudflare.com:3478?transport=udp",
            "turns:turn.cloudflare.com:5349?transport=tcp",
          ],
          username: `placeholder-turn-username-${n}`,
          credential: `placeholder-turn-credential-${n}`,
        },
      }),
      { status: 201, headers: { "content-type": "application/json" } },
    );
  }
  return originalFetch(url, init);
};

require("ts-node").register({
  transpileOnly: true,
  skipProject: true,
  compilerOptions: {
    module: "commonjs",
    moduleResolution: "node",
    esModuleInterop: true,
    target: "ES2022",
  },
});

const express = require("express");
const originalListen = express.application.listen;
let httpServer;
express.application.listen = function listen(...args) {
  const server = originalListen.apply(this, args);
  httpServer = server;
  return server;
};

require("../src/index.ts");
const { prisma } = require("../src/db.ts");
const { activeConnections } = require("../src/webrtc.ts");
const jose = require("jose");

const grip = new Keygrip([process.env.COOKIE_SECRET]);

function sessionCookie(idToken) {
  const value = Buffer.from(JSON.stringify({ id_token: idToken })).toString("base64");
  const sig = grip.sign(`session=${value}`);
  return `session=${value}; session.sig=${sig}`;
}

function cookiesFrom(response) {
  const list = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
  return list.map((line) => line.split(";")[0]).join("; ");
}

async function api(path, { method = "GET", cookie, body, headers } = {}) {
  const response = await originalFetch(`http://127.0.0.1:3000${path}`, {
    method,
    redirect: "manual",
    headers: {
      "content-type": "application/json",
      "x-forwarded-proto": "https",
      ...(cookie ? { cookie } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  return { status: response.status, body: parsed, headers: response.headers, text };
}

function assertRefused(status) {
  assert.ok(REFUSED.has(status), `expected a refusal status, received ${status}`);
}

function assertNoCredential(body) {
  const ice = body && typeof body === "object" ? body.iceServers : undefined;
  assert.equal(ice && ice.credential, undefined);
  assert.equal(ice && ice.username, undefined);
}

async function signIdToken(sub, email) {
  return new jose.SignJWT({ email })
    .setProtectedHeader({ alg: "RS256", kid: publicJwk.kid })
    .setIssuer("https://accounts.google.com")
    .setAudience(process.env.GOOGLE_CLIENT_ID)
    .setSubject(sub)
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(privateKey);
}

async function signedInCookie(sub, email) {
  return sessionCookie(await signIdToken(sub, email));
}

function fakeSocket() {
  const socket = new EventEmitter();
  socket.readyState = 1;
  socket.send = () => {};
  socket.close = () => {};
  socket.terminate = () => {};
  return socket;
}

function connectDevice(deviceId) {
  activeConnections.set(deviceId, [fakeSocket(), "203.0.113.10"]);
}

async function createUser(sub, email) {
  return prisma.user.upsert({
    where: { googleId: sub },
    update: { email },
    create: { googleId: sub, email },
  });
}

async function createDevice(sub, email) {
  const user = await createUser(sub, email);
  const deviceId = `device-${randomBytes(4).toString("hex")}`;
  await prisma.device.create({
    data: { id: deviceId, userId: user.id, name: "owned-device" },
  });
  return deviceId;
}

async function postIce(cookie, body) {
  const before = mintCalls.length;
  const response = await api("/webrtc/ice_config", { method: "POST", cookie, body });
  return { response, minted: mintCalls.slice(before) };
}

function assertMintShape(call, response) {
  assert.equal(call.method, "POST");
  assert.equal(
    call.url,
    `https://rtc.live.cloudflare.com/v1/turn/keys/${process.env.CLOUDFLARE_TURN_ID}/credentials/generate`,
  );
  const authorization = call.headers && (call.headers.Authorization || call.headers.authorization);
  assert.equal(authorization, `Bearer ${process.env.CLOUDFLARE_TURN_TOKEN}`);
  const requested = JSON.parse(call.body);
  assert.equal(typeof requested.ttl, "number");
  assert.ok(requested.ttl <= 3600);
  assert.equal(response.status, 200);
  const urls = response.body.iceServers.urls;
  const list = Array.isArray(urls) ? urls : [urls];
  assert.ok(list.some((url) => String(url).startsWith("turn:")));
  assert.equal(typeof response.body.iceServers.username, "string");
  assert.ok(response.body.iceServers.username.length > 0);
  assert.equal(typeof response.body.iceServers.credential, "string");
  assert.ok(response.body.iceServers.credential.length > 0);
}

before(async () => {
  const pair = await jose.generateKeyPair("RS256");
  privateKey = pair.privateKey;
  publicJwk = await jose.exportJWK(pair.publicKey);
  publicJwk.kid = "placeholder-google-kid";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
});

after(async () => {
  activeConnections.clear();
  if (httpServer) {
    await new Promise((resolve, reject) => httpServer.close((err) => (err ? reject(err) : resolve())));
  }
  await prisma.$disconnect();
});

test("relay credential minting is limited to an owned active device session", async (t) => {
  await t.test("a missing or invalid session does not mint a credential", async () => {
    const missing = await postIce(undefined, {});
    assert.equal(missing.response.status, 401);
    assertNoCredential(missing.response.body);
    assert.equal(missing.minted.length, 0);

    const invalid = await postIce(sessionCookie("placeholder-not-a-jwt"), { deviceId: "device-none" });
    assert.equal(invalid.response.status, 401);
    assertNoCredential(invalid.response.body);
    assert.equal(invalid.minted.length, 0);
  });

  await t.test("first Google sign-in has no domain gate, and that session cannot mint without a device", async () => {
    const sub = `google-sub-${randomBytes(4).toString("hex")}`;
    const email = `person-${randomBytes(3).toString("hex")}@example.com`;
    pendingUser = { sub, email };
    pendingIdToken = await signIdToken(sub, email);

    const start = await api("/oidc/google", {
      method: "POST",
      body: { returnTo: `${process.env.APP_HOSTNAME}/devices` },
    });
    assert.equal(start.status, 302);
    const location = new URL(start.headers.get("location"));
    assert.equal(location.origin + location.pathname, googleDocs.authorization_endpoint);
    assert.equal(location.searchParams.get("hd"), null);
    assert.equal(location.searchParams.has("client_id"), true);
    const state = location.searchParams.get("state");
    const startCookie = cookiesFrom(start);
    assert.ok(startCookie.includes("session="));

    const callbackQuery = new URLSearchParams({
      code: "placeholder-auth-code",
      state,
      iss: googleDocs.issuer,
    });
    const browserCallback = await api(`/oidc/callback?${callbackQuery}`, { cookie: startCookie });
    assert.equal(browserCallback.status, 200);
    assert.match(browserCallback.text, /\/oidc\/callback_o\?/);

    const callback = await api(`/oidc/callback_o?${callbackQuery}`, { cookie: startCookie });
    assert.equal(callback.status, 302);
    const sessionCookieHeader = cookiesFrom(callback);
    assert.match(sessionCookieHeader, /session=/);

    const user = await prisma.user.findUnique({ where: { googleId: sub } });
    assert.equal(user && user.email, email);

    for (let i = 0; i < 8; i += 1) {
      const attempt = await postIce(sessionCookieHeader, {});
      assertRefused(attempt.response.status);
      assertNoCredential(attempt.response.body);
      assert.equal(attempt.minted.length, 0);
    }
  });

  await t.test("an owned device with no active connection does not mint a credential", async () => {
    const sub = `google-sub-${randomBytes(4).toString("hex")}`;
    const email = "owner-offline@example.com";
    const deviceId = await createDevice(sub, email);
    const cookie = await signedInCookie(sub, email);
    activeConnections.delete(deviceId);

    const attempt = await postIce(cookie, { deviceId });
    assertRefused(attempt.response.status);
    assertNoCredential(attempt.response.body);
    assert.equal(attempt.minted.length, 0);
  });

  await t.test("one owned active device session mints one credential and a repeat does not", async () => {
    const sub = `google-sub-${randomBytes(4).toString("hex")}`;
    const email = "owner-online@example.com";
    const deviceId = await createDevice(sub, email);
    const cookie = await signedInCookie(sub, email);
    connectDevice(deviceId);

    const first = await postIce(cookie, { deviceId });
    assert.equal(first.minted.length, 1);
    assertMintShape(first.minted[0], first.response);

    const second = await postIce(cookie, { deviceId });
    assertRefused(second.response.status);
    assertNoCredential(second.response.body);
    assert.equal(second.minted.length, 0);
  });

  await t.test("a parallel burst mints one credential and refuses the rest before another generate call", async () => {
    const sub = `google-sub-${randomBytes(4).toString("hex")}`;
    const email = "owner-burst@example.com";
    const deviceId = await createDevice(sub, email);
    const cookie = await signedInCookie(sub, email);
    connectDevice(deviceId);

    const before = mintCalls.length;
    const attempts = await Promise.all(Array.from({ length: 8 }, () => postIce(cookie, { deviceId })));
    const successes = attempts.filter((attempt) => attempt.response.status === 200);
    const minted = mintCalls.slice(before);
    assert.equal(successes.length, 1);
    assert.equal(minted.length, 1);
    assertMintShape(minted[0], successes[0]);
    for (const attempt of attempts) {
      if (attempt.response.status === 200) continue;
      assertRefused(attempt.response.status);
      assertNoCredential(attempt.response.body);
    }
  });

  await t.test("a signed-in user cannot mint for a device they do not own", async () => {
    const ownerSub = `google-sub-${randomBytes(4).toString("hex")}`;
    const otherSub = `google-sub-${randomBytes(4).toString("hex")}`;
    const deviceId = await createDevice(ownerSub, "device-owner@example.com");
    connectDevice(deviceId);
    const otherCookie = await signedInCookie(otherSub, "other-person@example.com");
    await createUser(otherSub, "other-person@example.com");
    const otherDeviceId = await createDevice(otherSub, "other-person@example.com");
    connectDevice(otherDeviceId);

    const foreign = await postIce(otherCookie, { deviceId });
    assertRefused(foreign.response.status);
    assertNoCredential(foreign.response.body);
    assert.equal(foreign.minted.length, 0);

    const own = await postIce(otherCookie, { deviceId: otherDeviceId });
    assert.equal(own.minted.length, 1);
    assertMintShape(own.minted[0], own.response);
  });

  await t.test("two users with their own online devices can each mint one credential", async () => {
    const firstSub = `google-sub-${randomBytes(4).toString("hex")}`;
    const secondSub = `google-sub-${randomBytes(4).toString("hex")}`;
    const firstDevice = await createDevice(firstSub, "first-user@example.com");
    const secondDevice = await createDevice(secondSub, "second-user@example.com");
    connectDevice(firstDevice);
    connectDevice(secondDevice);
    const firstCookie = await signedInCookie(firstSub, "first-user@example.com");
    const secondCookie = await signedInCookie(secondSub, "second-user@example.com");

    const first = await postIce(firstCookie, { deviceId: firstDevice });
    const second = await postIce(secondCookie, { deviceId: secondDevice });
    assert.equal(first.minted.length, 1);
    assert.equal(second.minted.length, 1);
    assertMintShape(first.minted[0], first.response);
    assertMintShape(second.minted[0], second.response);

    const extra = await postIce(firstCookie, { deviceId: firstDevice });
    assertRefused(extra.response.status);
    assert.equal(extra.minted.length, 0);
  });

  await t.test("ending the device connection spends the allowance, and a new connection grants one more", async () => {
    const sub = `google-sub-${randomBytes(4).toString("hex")}`;
    const deviceId = await createDevice(sub, "reconnect-user@example.com");
    const cookie = await signedInCookie(sub, "reconnect-user@example.com");
    connectDevice(deviceId);

    const first = await postIce(cookie, { deviceId });
    assert.equal(first.minted.length, 1);
    assert.equal(first.response.status, 200);

    activeConnections.delete(deviceId);
    const whileOffline = await postIce(cookie, { deviceId });
    assertRefused(whileOffline.response.status);
    assertNoCredential(whileOffline.response.body);
    assert.equal(whileOffline.minted.length, 0);

    connectDevice(deviceId);
    const afterReconnect = await postIce(cookie, { deviceId });
    assert.equal(afterReconnect.minted.length, 1);
    assertMintShape(afterReconnect.minted[0], afterReconnect.response);

    const repeat = await postIce(cookie, { deviceId });
    assertRefused(repeat.response.status);
    assert.equal(repeat.minted.length, 0);
  });
});
