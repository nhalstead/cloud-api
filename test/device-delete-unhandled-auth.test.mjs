/**
 * Device deletion must refuse a caller who has no device secret and no
 * logged-in session. The refusal has to be an HTTP 401 from the running
 * process. The device row must still be there afterward, and a later
 * request must still be served.
 *
 * These tests fail while that refusal is dropped: the process exits and
 * the client never receives a 401.
 *
 * Run from the repository root, against the Node version in package.json
 * "engines" (21.1.0):
 *
 *   export NODE_21_BIN="$HOME/node-v21.1.0/bin/node"   # optional if that path exists
 *   export DATABASE_URL="postgresql://placeholder_user:placeholder-password@127.0.0.1:5432/cloud_api_test?schema=public"
 *   node --test --test-concurrency=1 test/device-delete-unhandled-auth.test.mjs
 *
 * The API listens on port 3000. Postgres must already be running and the
 * role in DATABASE_URL must be able to create the schema. The test applies
 * prisma/schema.prisma itself.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const databaseUrl =
  process.env.DATABASE_URL ||
  "postgresql://placeholder_user:placeholder-password@127.0.0.1:5432/cloud_api_test?schema=public";

const DEVICE_ID = "device-under-test";
const UNKNOWN_DEVICE_ID = "missing-device";
const GOOGLE_SUB = "placeholder-google-sub";
const PLACEHOLDER_BEARER = "placeholder-not-a-device-secret";

const childEnv = {
  PATH: process.env.PATH,
  HOME: process.env.HOME,
  LANG: process.env.LANG || "C.UTF-8",
  NODE_ENV: "production",
  DATABASE_URL: databaseUrl,
  COOKIE_SECRET: "placeholder-cookie-secret",
  GOOGLE_CLIENT_ID: "placeholder-client-id",
  GOOGLE_CLIENT_SECRET: "placeholder-client-secret",
  API_HOSTNAME: "http://127.0.0.1:3000",
  APP_HOSTNAME: "http://127.0.0.1:5173",
  CLOUDFLARE_TURN_ID: "placeholder-turn-id",
  CLOUDFLARE_TURN_TOKEN: "placeholder-turn-token",
  R2_ENDPOINT: "http://127.0.0.1:9000",
  R2_ACCESS_KEY_ID: "placeholder-access-key",
  R2_SECRET_ACCESS_KEY: "placeholder-secret-key",
  R2_BUCKET: "placeholder-bucket",
  R2_CDN_URL: "http://127.0.0.1:9000",
  CORS_ORIGINS: "http://127.0.0.1:5173",
};

function node21Binary() {
  const candidates = [
    process.env.NODE_21_BIN,
    path.join(os.homedir(), "node-v21.1.0", "bin", "node"),
  ].filter(Boolean);
  for (const bin of candidates) {
    if (!fs.existsSync(bin)) continue;
    const version = execFileSync(bin, ["-v"], { encoding: "utf8" }).trim();
    if (version === "v21.1.0") return bin;
  }
  throw new Error(
    "Node v21.1.0 is required (package.json engines). Install it and set NODE_21_BIN to the node binary.",
  );
}

const nodeBin = node21Binary();

let prisma;
let chain = Promise.resolve();

function exclusive(fn) {
  const result = chain.then(fn, fn);
  chain = result.then(
    () => {},
    () => {},
  );
  return result;
}

function httpRequest(method, requestPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: 3000,
        path: requestPath,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.setTimeout(3000, () => {
      req.destroy(new Error("timed out waiting for a response"));
    });
    req.on("error", reject);
    req.end();
  });
}

function startServer() {
  return new Promise((resolve, reject) => {
    const child = spawn(nodeBin, ["-r", "ts-node/register", "./src/index.ts"], {
      cwd: root,
      env: childEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const server = {
      child,
      stdoutText: () => stdout,
      stderrText: () => stderr,
    };

    const timer = setTimeout(() => {
      reject(
        new Error(
          `API did not start within 20s\nstdout:\n${stdout}\nstderr:\n${stderr}`,
        ),
      );
    }, 20000);

    const onExit = (code, signal) => {
      clearTimeout(timer);
      reject(
        new Error(
          `API exited during startup code=${code} signal=${signal}\nstdout:\n${stdout}\nstderr:\n${stderr}`,
        ),
      );
    };
    child.once("exit", onExit);

    const poll = setInterval(() => {
      if (stdout.includes("Server started on port 3000")) {
        clearInterval(poll);
        clearTimeout(timer);
        child.off("exit", onExit);
        resolve(server);
      }
    }, 50);
  });
}

async function stopServer(server) {
  const { child } = server;
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve();
    }, 2000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function whenExited(server, ms) {
  const { child } = server;
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function expectResponse(server, method, requestPath, headers, status) {
  let response;
  try {
    response = await httpRequest(method, requestPath, headers);
  } catch (error) {
    await whenExited(server, 1000);
    assert.fail(
      `${method} ${requestPath} did not return HTTP ${status} (${error.message}). ` +
        `process exit=${server.child.exitCode} signal=${server.child.signalCode}\n` +
        `${server.stderrText()}`,
    );
  }

  assert.equal(
    response.status,
    status,
    `${method} ${requestPath} body=${response.body}\n${server.stderrText()}`,
  );

  await whenExited(server, 400);
  assert.equal(
    server.child.exitCode,
    null,
    `${method} ${requestPath} returned ${status} and the API process then exited\n${server.stderrText()}`,
  );
  assert.equal(server.child.signalCode, null);
  return response;
}

async function expectDeviceRemains() {
  const device = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
  assert.ok(device, "unauthenticated device deletion removed the device row");
  assert.equal(device.id, DEVICE_ID);
}

before(async () => {
  process.env.DATABASE_URL = databaseUrl;
  execFileSync("npx", ["prisma", "db", "push", "--skip-generate", "--accept-data-loss"], {
    cwd: root,
    env: { ...process.env, DATABASE_URL: databaseUrl },
    stdio: "inherit",
  });
  const { PrismaClient } = await import("@prisma/client");
  prisma = new PrismaClient();
  await prisma.device.deleteMany({ where: { id: DEVICE_ID } });
  await prisma.user.deleteMany({ where: { googleId: GOOGLE_SUB } });
  await prisma.user.create({
    data: {
      googleId: GOOGLE_SUB,
      email: "placeholder@example.com",
      device: {
        create: {
          id: DEVICE_ID,
          name: "kept",
        },
      },
    },
  });
});

after(async () => {
  if (!prisma) return;
  await prisma.device.deleteMany({ where: { id: DEVICE_ID } });
  await prisma.user.deleteMany({ where: { googleId: GOOGLE_SUB } });
  await prisma.$disconnect();
});

test("a bearer secret that does not match the device is a 404 and the device remains", async () => {
  await exclusive(async () => {
    const server = await startServer();
    try {
      await expectResponse(
        server,
        "DELETE",
        `/devices/${DEVICE_ID}`,
        { authorization: `Bearer ${PLACEHOLDER_BEARER}` },
        404,
      );
      await expectDeviceRemains();
      await expectResponse(server, "GET", "/", {}, 200);
    } finally {
      await stopServer(server);
    }
  });
});

test("delete with no Authorization header and no session cookie returns 401 and the process keeps serving", async () => {
  await exclusive(async () => {
    const server = await startServer();
    try {
      await expectResponse(server, "DELETE", `/devices/${DEVICE_ID}`, {}, 401);
      await expectDeviceRemains();
      await expectResponse(server, "DELETE", `/devices/${DEVICE_ID}`, {}, 401);
      await expectDeviceRemains();
      await expectResponse(server, "GET", "/", {}, 200);
    } finally {
      await stopServer(server);
    }
  });
});

test("delete of an unknown device id without credentials returns 401 and does not remove a real device", async () => {
  await exclusive(async () => {
    const server = await startServer();
    try {
      await expectResponse(
        server,
        "DELETE",
        `/devices/${UNKNOWN_DEVICE_ID}`,
        {},
        401,
      );
      await expectDeviceRemains();
      await expectResponse(server, "GET", "/", {}, 200);
    } finally {
      await stopServer(server);
    }
  });
});

test("delete with a non-bearer Authorization header and an unsigned session cookie returns 401", async () => {
  await exclusive(async () => {
    const server = await startServer();
    try {
      await expectResponse(
        server,
        "DELETE",
        `/devices/${DEVICE_ID}`,
        {
          authorization: "Placeholder scheme",
          cookie: "session=placeholder-unsigned",
        },
        401,
      );
      await expectDeviceRemains();
      await expectResponse(server, "GET", "/", {}, 200);
    } finally {
      await stopServer(server);
    }
  });
});
