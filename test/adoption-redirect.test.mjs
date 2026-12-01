process.env.DATABASE_URL ||= "postgresql://jetkvm@127.0.0.1:5432/jetkvm";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const { after, afterEach, before, describe, test } = await import("node:test");
const assert = await import("node:assert/strict");
const crypto = await import("node:crypto");
const { once } = await import("node:events");
const { setTimeout: delay } = await import("node:timers/promises");
const { WebSocket } = await import("ws");
const { decodeJwt } = await import("jose");
const { PrismaClient } = await import("@prisma/client");
const worldModule = await import("./support/world.mjs");

const {
  API_ORIGIN,
  APP_ORIGIN,
  ATTACKER_ORIGIN,
  ATTACKER_PORT,
  NODE_PORT,
  VICTIM_EMAIL,
  VICTIM_SUB,
  safeHref,
  safeTrace,
  startWorld,
} = worldModule;

// These tests specify the safe behavior of Google sign-in and device adoption.
// They fail while an untrusted return address can carry the adoption token and
// the ID token, and while that adoption token can be redeemed without the
// sign-in session that created it.

const ADOPTION_FIELDS = ["tempToken", "oidcGoogle", "deviceId"];

let world;
let prisma;

describe("device adoption redirect", { concurrency: false }, () => {
before(async () => {
  world = await startWorld();
  prisma = new PrismaClient();
  await prisma.$connect();
});

after(async () => {
  await prisma?.$disconnect();
  await world?.stop();
});

test("rejects untrusted return addresses before starting Google sign-in", async () => {
  const samples = [
    `${ATTACKER_ORIGIN}/hook`,
    `${APP_ORIGIN}@localhost:${ATTACKER_PORT}/hook`,
    "https://127.0.0.1:4010.localhost/devices",
    "http://127.0.0.1:4010/devices",
    "https://localhost:4010/devices",
  ];
  const accepted = [];
  for (const returnTo of samples) {
    const response = await postSignIn({ returnTo, deviceId: "device-rejected" });
    if (startedSignIn(response)) accepted.push(returnTo);
  }
  assert.deepEqual(accepted, []);
});

test("starts Google sign-in for a return address on the app origin", async () => {
  const response = await postSignIn({
    returnTo: `${APP_ORIGIN}/devices`,
    deviceId: "device-allowed-start",
  });
  assert.equal(startedSignIn(response), true);
});

test("cross-site adoption does not disclose credentials or hand over an adopted device", async () => {
  const deviceId = "device-already-adopted";
  const existingSecret = placeholderSecret();
  await seedDevice(deviceId, existingSecret);
  const original = connectDevice(existingSecret, deviceId);
  await opened(original.ws);

  const flow = await runFlow({ returnTo: `${ATTACKER_ORIGIN}/hook`, deviceId });
  const violations = [];
  if (!flow.rejected) {
    if (flow.attacker.some((hit) => hit.pathname === "/hook")) {
      violations.push("the browser was sent to the untrusted return address");
    }
    noteRedirectLeak(flow.attacker, "/hook", violations);
    const hook = flow.attacker.find((hit) => hit.pathname === "/hook");
    if (hook?.params.tempToken) {
      const redeemed = await redeem(hook.params.tempToken, null);
      if (redeemed.secret) {
        violations.push("the device-token route issued a device secret without the sign-in session");
        const attacker = connectDevice(redeemed.secret, deviceId);
        await opened(attacker.ws);
        await delay(200);
        if (original.state.closed) {
          violations.push("the adopted device's existing socket was disconnected");
        }
        await createSession(flow.cookieHeader, deviceId);
        const delivered = attacker.messages.some(
          (names) => names.includes("sd") && names.includes("OidcGoogle"),
        );
        if (delivered) {
          violations.push(
            "the attacker socket received the remote-session description and the caller's ID token",
          );
        }
        attacker.ws.close();
      }
    }
  }

  const row = await prisma.device.findUnique({
    where: { id: deviceId },
    select: { secretToken: true, tempToken: true },
  });
  if (!row || row.secretToken !== existingSecret || row.tempToken != null) {
    violations.push("the untrusted sign-in changed the device secret or issued an adoption token");
  }
  original.ws.close();
  finish(violations, flow);
});

test("a return address that only begins with the app origin does not receive adoption credentials", async () => {
  const deviceId = "device-prefix-bypass";
  const existingSecret = placeholderSecret();
  await seedDevice(deviceId, existingSecret);
  const flow = await runFlow({
    returnTo: `${APP_ORIGIN}@localhost:${ATTACKER_PORT}/hook`,
    deviceId,
  });
  const violations = [];
  if (!flow.rejected) {
    if (flow.attacker.some((hit) => hit.pathname === "/hook")) {
      violations.push("the browser was sent to the untrusted return address");
    }
    noteRedirectLeak(flow.attacker, "/hook", violations);
  }
  const row = await prisma.device.findUnique({
    where: { id: deviceId },
    select: { secretToken: true, tempToken: true },
  });
  if (!row || row.secretToken !== existingSecret || row.tempToken != null) {
    violations.push("the prefixed return address changed the device secret or issued an adoption token");
  }
  finish(violations, flow);
});

test("sign-in without a device id does not send the browser to an untrusted return address", async () => {
  const flow = await runFlow({ returnTo: `${ATTACKER_ORIGIN}/hook` });
  const violations = [];
  if (!flow.rejected) {
    const hook = flow.attacker.find((hit) => hit.pathname === "/hook");
    if (hook) violations.push("the browser was sent to the untrusted return address");
    noteRedirectLeak(flow.attacker, "/hook", violations);
  }
  finish(violations, flow);
});

test("an id the account does not yet own is not adopted through an untrusted return address", async () => {
  const deviceId = "device-not-yet-adopted";
  const flow = await runFlow({ returnTo: `${ATTACKER_ORIGIN}/hook`, deviceId });
  const violations = [];
  if (!flow.rejected) {
    if (flow.attacker.some((hit) => hit.pathname === "/hook")) {
      violations.push("the browser was sent to the untrusted return address");
    }
    noteRedirectLeak(flow.attacker, "/hook", violations);
  }
  const row = await prisma.device.findUnique({ where: { id: deviceId }, select: { id: true } });
  if (row) violations.push("the untrusted sign-in adopted a new device id onto the account");
  finish(violations, flow);
});

test("only the sign-in session that created an adoption token can redeem it, and the app redirect does not carry it", async () => {
  const anonymous = await adoptOnApp("device-redeem-anonymous");
  const other = await adoptOnApp("device-redeem-other");
  const owner = await adoptOnApp("device-redeem-owner");
  const violations = [];

  for (const flow of [anonymous, other, owner]) {
    if (flow.rejected) {
      violations.push("an app-origin return address was rejected");
      continue;
    }
    const landed = flow.app.find((hit) => hit.pathname === "/devices");
    const leaked = (landed?.names || []).filter((name) => name === "tempToken" || name === "oidcGoogle");
    if (leaked.length) {
      violations.push(`the app redirect query included ${leaked.join(", ")}`);
    }
    if (landed?.params.oidcGoogle) {
      const payload = decodeJwt(landed.params.oidcGoogle);
      if (payload.email === VICTIM_EMAIL && payload.sub === VICTIM_SUB) {
        violations.push("the app redirect's ID token carries the account email and Google subject");
      }
    }
  }

  const anonymousToken = await adoptionToken("device-redeem-anonymous");
  const otherToken = await adoptionToken("device-redeem-other");
  const ownerToken = await adoptionToken("device-redeem-owner");

  if (anonymousToken && (await redeem(anonymousToken, null)).secret) {
    violations.push("an adoption token was redeemed with no sign-in session");
  }
  if (otherToken && owner.cookieHeader && (await redeem(otherToken, owner.cookieHeader)).secret) {
    violations.push("an adoption token was redeemed by a different sign-in session");
  }
  if (!ownerToken || !(await redeem(ownerToken, owner.cookieHeader)).secret) {
    violations.push("the sign-in session that started adoption could not redeem its adoption token");
  }
  finish(violations, owner);
});

async function adoptOnApp(deviceId) {
  return runFlow({ returnTo: `${APP_ORIGIN}/devices`, deviceId });
}

async function adoptionToken(deviceId) {
  const row = await prisma.device.findUnique({
    where: { id: deviceId },
    select: { tempToken: true },
  });
  return row?.tempToken || null;
}

async function seedDevice(deviceId, secretToken) {
  await prisma.user.create({
    data: {
      googleId: VICTIM_SUB,
      email: VICTIM_EMAIL,
      device: { create: { id: deviceId, secretToken, name: "kitchen" } },
    },
  });
}

async function runFlow({ returnTo, deviceId }) {
  const cursor = {
    proxy: world.proxyLog.length,
    attacker: world.attackerHits.length,
    app: world.appHits.length,
  };
  const browser = await world.chrome.flow({ returnTo, deviceId });
  const trace = world.proxyLog.slice(cursor.proxy);
  const post = [...trace].reverse().find((entry) => entry.method === "POST" && entry.pathname === "/oidc/google");
  if (!post) {
    throw new Error(
      `harness: sign-in request was not observed\nfinal ${safeHref(browser.finalHref)}\n${JSON.stringify(safeTrace(trace))}\n${redact(world.serverLog.join("")).slice(-2000)}`,
    );
  }
  const rejected = post.status >= 400 && !isAuthorize(post.location);
  if (!rejected) {
    const callback = trace.find((entry) => entry.pathname === "/oidc/callback_o");
    if (!callback) {
      throw new Error(
        `harness: sign-in did not reach the session callback\n${JSON.stringify(safeTrace(trace))}\n${redact(world.serverLog.join("")).slice(-2500)}`,
      );
    }
    if (callback.status >= 400) {
      throw new Error(
        `harness: session callback returned ${callback.status}; idp ${JSON.stringify(world.idp.stats)}\n${JSON.stringify(safeTrace(trace))}`,
      );
    }
  }
  return {
    rejected,
    trace,
    attacker: world.attackerHits.slice(cursor.attacker),
    app: world.appHits.slice(cursor.app),
    cookieHeader: browser.cookieHeader,
    finalHref: browser.finalHref,
  };
}

function noteRedirectLeak(hits, pathname, violations) {
  const hit = hits.find((entry) => entry.pathname === pathname);
  if (!hit) return;
  const leaked = hit.names.filter((name) => ADOPTION_FIELDS.includes(name));
  if (leaked.length) violations.push(`the untrusted page received query fields ${leaked.join(", ")}`);
  if (!hit.params.oidcGoogle) return;
  const payload = decodeJwt(hit.params.oidcGoogle);
  if (payload.email === VICTIM_EMAIL && payload.sub === VICTIM_SUB) {
    violations.push("the untrusted page received an ID token with the account email and Google subject");
  }
}

function redact(text) {
  return text.replace(/[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}/g, "[jwt]");
}

function finish(violations, flow) {
  if (violations.length === 0) return;
  throw new Error(
    `${violations.join("\n")}\nfinal ${safeHref(flow.finalHref)}\n${JSON.stringify(safeTrace(flow.trace))}`,
  );
}

async function postSignIn(fields) {
  const response = await fetch(`${API_ORIGIN}/oidc/google`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: ATTACKER_ORIGIN,
    },
    body: new URLSearchParams(fields),
  });
  await response.arrayBuffer();
  return response;
}

function startedSignIn(response) {
  const location = response.headers.get("location") || "";
  return response.status === 302 && isAuthorizeLocation(location);
}

function isAuthorize(location) {
  return Boolean(location && location.pathname === "/authorize");
}

function isAuthorizeLocation(location) {
  try {
    return new URL(location).pathname === "/authorize";
  } catch {
    return false;
  }
}

async function redeem(tempToken, cookie) {
  const response = await fetch(`${API_ORIGIN}/devices/token`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(cookie ? { cookie } : {}),
    },
    body: JSON.stringify({ tempToken }),
  });
  if (!response.ok) {
    await response.arrayBuffer();
    return { secret: null, status: response.status };
  }
  const body = await response.json();
  return { secret: body.secretToken || null, status: response.status };
}

async function createSession(cookie, deviceId) {
  const response = await fetch(`${API_ORIGIN}/webrtc/session`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({ id: deviceId, sd: "session-description" }),
  });
  await response.arrayBuffer();
  return response.status;
}

function connectDevice(secret, deviceId) {
  const messages = [];
  const state = { closed: false };
  const ws = new WebSocket(`ws://127.0.0.1:${NODE_PORT}/`, {
    headers: {
      authorization: `Bearer ${secret}`,
      "x-device-id": deviceId,
    },
  });
  ws.on("message", (data) => {
    let names = [];
    try {
      names = Object.keys(JSON.parse(data.toString()));
    } catch {
      names = [];
    }
    messages.push(names);
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ ok: true }));
  });
  ws.on("close", () => {
    state.closed = true;
  });
  return { ws, messages, state };
}

function opened(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("device socket did not open")), 5000);
    ws.once("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function placeholderSecret() {
  return `placeholder-device-secret-${crypto.randomBytes(8).toString("hex")}`;
}

afterEach(async () => {
  // The device socket close handler writes lastSeen. Let that finish before
  // deleting the row so the API process does not die on a rejected update.
  await delay(300);
  await prisma.device.deleteMany();
  await prisma.user.deleteMany();
});
});
