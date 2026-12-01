import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { WebSocket } from "ws";
import { startIdentityProvider } from "./idp.mjs";

export const CLIENT_ID = "placeholder-google-client";
export const CLIENT_SECRET = "placeholder-google-client-secret";
export const COOKIE_SECRET = "placeholder-cookie-secret";
export const VICTIM_SUB = "victim-google-sub";
export const VICTIM_EMAIL = "victim@example.com";

export const API_PORT = 3443;
export const NODE_PORT = 3000;
export const IDP_HTTP_PORT = 3999;
export const IDP_HTTPS_PORT = 4443;
export const ATTACKER_PORT = 4001;
export const APP_PORT = 4010;

export const API_ORIGIN = `https://127.0.0.1:${API_PORT}`;
export const APP_ORIGIN = `https://127.0.0.1:${APP_PORT}`;
export const ATTACKER_ORIGIN = `https://localhost:${ATTACKER_PORT}`;
export const IDP_ORIGIN = `https://localhost:${IDP_HTTPS_PORT}`;

const tlsDir = "/tmp/adoption-redirect-test";

export async function startWorld() {
  fs.mkdirSync(tlsDir, { recursive: true });
  const certPath = `${tlsDir}/cert.pem`;
  const keyPath = `${tlsDir}/key.pem`;
  await run("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost,IP:127.0.0.1",
  ]);
  const tls = { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) };

  const idp = await startIdentityProvider({
    httpPort: IDP_HTTP_PORT,
    httpsPort: IDP_HTTPS_PORT,
    tls,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    subject: VICTIM_SUB,
    email: VICTIM_EMAIL,
    authorizeOrigin: IDP_ORIGIN,
  });

  const proxyLog = [];
  const proxy = https.createServer(tls, (req, res) => {
    const url = new URL(req.url, API_ORIGIN);
    const headers = { ...req.headers, "x-forwarded-proto": "https" };
    delete headers.connection;
    delete headers["proxy-connection"];
    delete headers["keep-alive"];
    delete headers["transfer-encoding"];
    const upstream = http.request(
      {
        hostname: "127.0.0.1",
        port: NODE_PORT,
        method: req.method,
        path: req.url,
        headers,
      },
      (upstreamResponse) => {
        const location = locationParts(upstreamResponse.headers.location);
        proxyLog.push({
          method: req.method,
          pathname: url.pathname,
          status: upstreamResponse.statusCode,
          hadCookie: Boolean(req.headers.cookie),
          location,
          cookieAttrs: cookieAttributeNames(upstreamResponse.headers["set-cookie"]),
        });
        res.writeHead(upstreamResponse.statusCode, upstreamResponse.headers);
        upstreamResponse.pipe(res);
      },
    );
    upstream.on("error", (error) => {
      proxyLog.push({
        method: req.method,
        pathname: url.pathname,
        status: 0,
        hadCookie: Boolean(req.headers.cookie),
        location: null,
        cookieAttrs: [],
        error: error.code || error.message,
      });
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstream);
  });
  await listen(proxy, API_PORT);

  const attackerHits = [];
  const attacker = https.createServer(tls, (req, res) => {
    const url = new URL(req.url, ATTACKER_ORIGIN);
    if (url.pathname === "/launch") {
      const returnTo = url.searchParams.get("returnTo") || "";
      const deviceId = url.searchParams.get("deviceId");
      const deviceField =
        deviceId == null
          ? ""
          : `<input type="hidden" name="deviceId" value="${escapeAttr(deviceId)}">`;
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html>
        <html><body>
          <form method="POST" action="${API_ORIGIN}/oidc/google">
            <input type="hidden" name="returnTo" value="${escapeAttr(returnTo)}">
            ${deviceField}
          </form>
          <script>document.forms[0].submit()</script>
        </body></html>`);
      return;
    }
    attackerHits.push(recordHit(url));
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>landed</title><p>landed</p>");
  });
  await listen(attacker, ATTACKER_PORT);

  const appHits = [];
  const app = https.createServer(tls, (req, res) => {
    const url = new URL(req.url, APP_ORIGIN);
    appHits.push(recordHit(url));
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>app</title><p>app</p>");
  });
  await listen(app, APP_PORT);

  const serverLog = [];
  const server = spawn(
    "node",
    ["-r", "./test/support/patch-https.cjs", "-r", "ts-node/register", "./src/index.ts"],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: "production",
        API_HOSTNAME: API_ORIGIN,
        APP_HOSTNAME: APP_ORIGIN,
        GOOGLE_CLIENT_ID: CLIENT_ID,
        GOOGLE_CLIENT_SECRET: CLIENT_SECRET,
        COOKIE_SECRET,
        OIDC_IDP_HTTP: `http://127.0.0.1:${IDP_HTTP_PORT}`,
        CORS_ORIGINS: APP_ORIGIN,
        DATABASE_URL: process.env.DATABASE_URL,
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  server.stdout.on("data", (chunk) => serverLog.push(chunk.toString()));
  server.stderr.on("data", (chunk) => serverLog.push(chunk.toString()));
  server.on("exit", (code) => serverLog.push(`\nserver exit ${code}\n`));
  await waitForHttpOk();

  const chrome = await startChrome();

  return {
    idp,
    proxyLog,
    attackerHits,
    appHits,
    serverLog,
    chrome,
    async stop() {
      chrome.stop();
      server.kill("SIGTERM");
      await Promise.all([
        closeServer(proxy),
        closeServer(attacker),
        closeServer(app),
        idp.close(),
        once(server, "exit").then(() => undefined, () => undefined),
      ]);
    },
  };
}

function recordHit(url) {
  return {
    pathname: url.pathname,
    names: [...url.searchParams.keys()],
    params: Object.fromEntries(url.searchParams.entries()),
  };
}

function locationParts(value) {
  if (!value || Array.isArray(value)) return null;
  try {
    const url = new URL(value, API_ORIGIN);
    return { origin: url.origin, pathname: url.pathname };
  } catch {
    return null;
  }
}

function cookieAttributeNames(header) {
  const list = Array.isArray(header) ? header : header ? [header] : [];
  return list.map((cookie) =>
    cookie
      .split(";")
      .slice(1)
      .map((part) => part.trim().split("=")[0].toLowerCase())
      .filter(Boolean),
  );
}

function escapeAttr(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;");
}

async function waitForHttpOk() {
  const deadline = Date.now() + 20000;
  let lastError = "server did not listen";
  while (Date.now() < deadline) {
    try {
      const status = await new Promise((resolve, reject) => {
        const req = http.get({ hostname: "127.0.0.1", port: NODE_PORT, path: "/" }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on("error", reject);
      });
      if (status === 200) return;
      lastError = `status ${status}`;
    } catch (error) {
      lastError = error.message;
    }
    await delay(100);
  }
  throw new Error(`API server did not start: ${lastError}`);
}

async function startChrome() {
  const profile = `${tlsDir}/chrome-profile`;
  fs.rmSync(profile, { recursive: true, force: true });
  const chrome = spawn(
    "google-chrome",
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--remote-debugging-port=9222",
      "--remote-allow-origins=*",
      `--user-data-dir=${profile}`,
      "--ignore-certificate-errors",
      "--allow-insecure-localhost",
      "--no-first-run",
      "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const chromeLog = [];
  chrome.stderr.on("data", (chunk) => chromeLog.push(chunk.toString()));
  const version = await waitForJson("http://127.0.0.1:9222/json/version");
  const browser = new Cdp(version.webSocketDebuggerUrl);
  await browser.open();
  return {
    log: chromeLog,
    stop() {
      browser.close();
      chrome.kill("SIGTERM");
    },
    async flow({ returnTo, deviceId }) {
      const { browserContextId } = await browser.send("Target.createBrowserContext");
      try {
        const { targetId } = await browser.send("Target.createTarget", {
          url: "about:blank",
          browserContextId,
        });
        const { sessionId } = await browser.send("Target.attachToTarget", {
          targetId,
          flatten: true,
        });
        await browser.send("Page.enable", {}, sessionId);
        await browser.send("Network.enable", {}, sessionId);
        const launch = new URL("/launch", ATTACKER_ORIGIN);
        launch.searchParams.set("returnTo", returnTo);
        if (deviceId != null) launch.searchParams.set("deviceId", deviceId);
        await browser.send("Page.navigate", { url: launch.toString() }, sessionId);
        const finalHref = await settle(browser, sessionId);
        const cookieResult = await browser.send(
          "Network.getCookies",
          { urls: [API_ORIGIN] },
          sessionId,
        );
        const cookieHeader = (cookieResult.cookies || [])
          .map((cookie) => `${cookie.name}=${cookie.value}`)
          .join("; ");
        return { finalHref, cookieHeader };
      } finally {
        await browser.send("Target.disposeBrowserContext", { browserContextId }).catch(() => undefined);
      }
    },
  };
}

async function settle(browser, sessionId) {
  let previous = "";
  let stable = 0;
  let latest = "";
  for (let attempt = 0; attempt < 40; attempt += 1) {
    await delay(250);
    const evaluated = await browser.send(
      "Runtime.evaluate",
      { expression: "location.href", returnByValue: true },
      sessionId,
    );
    latest = evaluated.result?.value || "";
    if (latest && latest === previous && latest !== "about:blank") stable += 1;
    else stable = 0;
    previous = latest;
    if (stable >= 2 && !latest.endsWith("/launch")) return latest;
  }
  return latest;
}

class Cdp {
  constructor(url) {
    this.url = url;
    this.next = 0;
    this.pending = new Map();
  }

  open() {
    this.ws = new WebSocket(this.url);
    this.ws.on("message", (buf) => {
      const message = JSON.parse(buf.toString());
      if (!message.id || !this.pending.has(message.id)) return;
      const { resolve, reject } = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (message.error) reject(new Error(JSON.stringify(message.error)));
      else resolve(message.result || {});
    });
    return once(this.ws, "open");
  }

  send(method, params = {}, sessionId) {
    const id = ++this.next;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    this.ws.send(JSON.stringify(payload));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
    });
  }

  close() {
    this.ws?.close();
  }
}

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, () => resolve());
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function run(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "ignore" });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`${command} exited ${code}`));
    });
  });
}

async function waitForJson(url) {
  const deadline = Date.now() + 20000;
  let lastError = "debugger did not listen";
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) return response.json();
      lastError = `status ${response.status}`;
    } catch (error) {
      lastError = error.message;
    }
    await delay(100);
  }
  throw new Error(`Chrome debugger did not start: ${lastError}`);
}

export function safeHits(hits) {
  return hits.map((hit) => ({ pathname: hit.pathname, names: hit.names }));
}

export function safeTrace(trace) {
  return trace.map((entry) => ({
    method: entry.method,
    pathname: entry.pathname,
    status: entry.status,
    hadCookie: entry.hadCookie,
    location: entry.location,
    cookieAttrs: entry.cookieAttrs,
    error: entry.error || null,
  }));
}

export function safeHref(href) {
  try {
    const url = new URL(href);
    return `${url.origin}${url.pathname} params=${[...url.searchParams.keys()].join(",")}`;
  } catch {
    return "unparsed-url";
  }
}
