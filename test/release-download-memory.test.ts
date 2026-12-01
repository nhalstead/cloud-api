/**
 * Security contract for the public release routes
 *   GET /releases/app/latest
 *   GET /releases/system_recovery/latest
 *
 * Those handlers download a whole release object from storage, concatenate
 * every chunk into one buffer, then hash it and redirect. No session is
 * required. These tests exercise that path through the real HTTP routes and
 * the real S3 client against a local storage server.
 *
 * They fail while that buffering remains:
 *   - several in-flight downloads retain one full copy each
 *   - an object larger than MAX_RELEASE_OBJECT_BYTES is not rejected until
 *     the storage stream ends
 *
 * A fix passes when a download keeps only a small window of payload bytes,
 * an object over the cap is rejected while the storage stream is still open,
 * a matching hash still redirects, and a mismatch still does not.
 *
 * Run:
 *   NODE_OPTIONS='--expose-gc' \
 *   TS_NODE_COMPILER_OPTIONS='{"module":"commonjs","moduleResolution":"node"}' \
 *   node -r ts-node/register --test --test-force-exit --test-concurrency=1 \
 *   test/release-download-memory.test.ts
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import http from "node:http";
import { after, before, describe, test } from "node:test";
import type { AddressInfo } from "node:net";
import type { ServerResponse } from "node:http";

/** Largest release object the API may accept. */
const MAX_RELEASE_OBJECT_BYTES = 16 * 1024 * 1024;

/**
 * Most payload bytes one API process may retain for all in-flight release
 * downloads combined. A streaming digest stays under this. Buffer.concat of
 * the objects does not.
 */
const MAX_RETAINED_RELEASE_BYTES = 2 * 1024 * 1024;

const RETENTION_OBJECT_BYTES = 4 * 1024 * 1024;
const RETENTION_CONCURRENCY = 3;
const CDN_URL = "https://cdn.example.test";
const BUCKET = "releases";
const VERSION = "1.2.3";

const APP_PATH = `/releases/app/latest`;
const SYSTEM_PATH = `/releases/system_recovery/latest`;
const APP_OBJECT_KEY = `app/${VERSION}/jetkvm_app`;
const SYSTEM_OBJECT_KEY = `system/${VERSION}/update.img`;
const APP_REDIRECT = `${CDN_URL}/${APP_OBJECT_KEY}`;
const SYSTEM_REDIRECT = `${CDN_URL}/${SYSTEM_OBJECT_KEY}`;

type Mode =
  | { kind: "bytes"; body: Buffer; hashText: string }
  | { kind: "hold"; body: Buffer; hashText: string }
  | { kind: "oversize" };

type HeldDownload = {
  res: ServerResponse;
  sent: number;
  target: number;
};

const held: HeldDownload[] = [];
let mode: Mode = { kind: "bytes", body: Buffer.alloc(0), hashText: "" };
let storage: http.Server;
let apiBase: string;

function gc(): void {
  const run = (global as { gc?: () => void }).gc;
  if (typeof run !== "function") {
    throw new Error("re-run with node --expose-gc so retained buffers can be measured");
  }
  run();
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sha256(body: Buffer): string {
  return createHash("sha256").update(body).digest("hex");
}

function xmlEscape(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function listXml(prefix: string): string {
  const folder = `${prefix}${VERSION}/`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>${BUCKET}</Name>
  <Prefix>${xmlEscape(prefix)}</Prefix>
  <Delimiter>/</Delimiter>
  <IsTruncated>false</IsTruncated>
  <CommonPrefixes><Prefix>${xmlEscape(folder)}</Prefix></CommonPrefixes>
</ListBucketResult>`;
}

function sendBuffer(res: ServerResponse, status: number, type: string, body: Buffer | string): void {
  const payload = typeof body === "string" ? Buffer.from(body) : body;
  res.writeHead(status, {
    "content-type": type,
    "content-length": payload.length,
  });
  res.end(payload);
}

function pathnameOf(url: string): string {
  return new URL(url, "http://storage.local").pathname;
}

function isObjectRequest(pathname: string): boolean {
  return (
    (pathname.endsWith("/jetkvm_app") || pathname.endsWith("/update.img")) &&
    !pathname.endsWith(".sha256")
  );
}

function writeAll(res: ServerResponse, body: Buffer, onDone: () => void): void {
  let offset = 0;
  const chunkSize = 64 * 1024;
  const writeSome = () => {
    if (res.destroyed || res.writableEnded) return;
    while (offset < body.length) {
      const end = Math.min(offset + chunkSize, body.length);
      let ok = true;
      try {
        ok = res.write(body.subarray(offset, end));
      } catch {
        return;
      }
      offset = end;
      if (!ok) {
        res.once("drain", writeSome);
        return;
      }
    }
    onDone();
  };
  writeSome();
}

function releaseHeld(): void {
  const pending = held.splice(0, held.length);
  for (const item of pending) {
    if (!item.res.destroyed && !item.res.writableEnded) {
      item.res.end();
    }
  }
}

function trackHold(res: ServerResponse, target: number): void {
  const item: HeldDownload = { res, sent: 0, target };
  held.push(item);
  res.on("close", () => {
    const index = held.indexOf(item);
    if (index >= 0) held.splice(index, 1);
  });
  const chunk = Buffer.alloc(64 * 1024, 0x61);
  const writeSome = () => {
    if (res.destroyed || res.writableEnded) return;
    while (item.sent < target) {
      const n = Math.min(chunk.length, target - item.sent);
      let ok = true;
      try {
        ok = res.write(chunk.subarray(0, n));
      } catch {
        return;
      }
      item.sent += n;
      if (!ok) {
        res.once("drain", writeSome);
        return;
      }
    }
  };
  writeSome();
}

async function waitForHeld(count: number, target: number): Promise<void> {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    const ready = held.filter(
      (item) => item.sent >= target && item.res.socket?.writableLength === 0 && !item.res.destroyed,
    );
    if (ready.length >= count) return;
    await delay(20);
  }
  throw new Error(
    `storage delivered ${held.filter((item) => item.sent >= target).length} of ${count} in-flight objects`,
  );
}

function startStorage(): Promise<void> {
  storage = http.createServer((req, res) => {
    const url = req.url || "/";
    const pathname = pathnameOf(url);
    req.on("error", () => {});
    res.on("error", () => {});

    if (url.includes("list-type=2")) {
      const prefix = new URL(url, "http://storage.local").searchParams.get("prefix") || "";
      sendBuffer(res, 200, "application/xml", listXml(prefix));
      return;
    }

    if (pathname.endsWith(".sha256")) {
      const hashText = mode.kind === "oversize" ? "00\n" : mode.hashText;
      sendBuffer(res, 200, "text/plain", hashText);
      return;
    }

    if (!isObjectRequest(pathname)) {
      sendBuffer(res, 404, "text/plain", "not found");
      return;
    }

    if (mode.kind === "oversize") {
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": String(64 * 1024 * 1024),
      });
      trackHold(res, MAX_RELEASE_OBJECT_BYTES + 64 * 1024);
      return;
    }

    if (mode.kind === "hold") {
      res.writeHead(200, { "content-type": "application/octet-stream" });
      trackHold(res, mode.body.length);
      return;
    }

    res.writeHead(200, {
      "content-type": "application/octet-stream",
      "content-length": mode.body.length,
    });
    writeAll(res, mode.body, () => res.end());
  });

  return new Promise((resolve, reject) => {
    storage.once("error", reject);
    storage.listen(0, "127.0.0.1", () => resolve());
  });
}

async function loadApi(): Promise<void> {
  const address = storage.address() as AddressInfo;
  process.env.R2_ENDPOINT = `http://127.0.0.1:${address.port}`;
  process.env.R2_ACCESS_KEY_ID = "test-access-key";
  process.env.R2_SECRET_ACCESS_KEY = "test-secret-key";
  process.env.R2_BUCKET = BUCKET;
  process.env.R2_CDN_URL = CDN_URL;
  process.env.DATABASE_URL = "postgresql://127.0.0.1:1/none";
  process.env.COOKIE_SECRET = "test-cookie-secret";
  process.env.NODE_ENV = "test";

  // Startup connects to Postgres, which these routes never query. Stub that
  // client so the unused connection cannot fail the process.
  const Module = require("module") as {
    prototype: { require: (id: string) => unknown };
  };
  const originalRequire = Module.prototype.require;
  Module.prototype.require = function (this: unknown, id: string) {
    if (id === "@prisma/client") {
      return {
        PrismaClient: class {
          $connect(): Promise<void> {
            return Promise.resolve();
          }
          $disconnect(): Promise<void> {
            return Promise.resolve();
          }
        },
      };
    }
    return originalRequire.apply(this, arguments as unknown as [string]);
  };

  // The API module opens its own listener. Load it only after storage env is set.
  require("../src/index");
  Module.prototype.require = originalRequire;
  apiBase = "http://127.0.0.1:3000";
  await delay(50);
}

async function getPublic(path: string, signal?: AbortSignal): Promise<Response> {
  return fetch(`${apiBase}${path}`, {
    redirect: "manual",
    headers: { accept: "*/*" },
    signal,
  });
}

async function settledRetained(baseline: number): Promise<number> {
  // Socket copies show up in the first sample and disappear once a streaming
  // reader has hashed them. Bytes kept by the handler are still there after
  // several collections. The last sample is that settled amount.
  let settled = 0;
  for (let attempt = 0; attempt < 5; attempt++) {
    await delay(100);
    gc();
    gc();
    settled = process.memoryUsage().arrayBuffers - baseline;
  }
  return settled;
}

describe("public release downloads", { concurrency: 1 }, () => {
  before(async () => {
    process.on("unhandledRejection", (error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("Can't reach database server")) return;
      console.error(error);
    });
    await startStorage();
    const tiny = Buffer.from("release-bytes");
    mode = { kind: "bytes", body: tiny, hashText: `${sha256(tiny)}\n` };
    await loadApi();
    const app = await getPublic(APP_PATH);
    const system = await getPublic(SYSTEM_PATH);
    assert.equal(app.status, 302);
    assert.equal(system.status, 302);
  });

  after(async () => {
    releaseHeld();
    storage.close();
    for (const handle of (process as NodeJS.Process & { _getActiveHandles?: () => Array<{ close?: () => void }> })
      ._getActiveHandles?.() ?? []) {
      if (typeof handle.close === "function") {
        try {
          handle.close();
        } catch {
          // Already closed.
        }
      }
    }
    try {
      const db = require("../src/db") as { prisma: { $disconnect: () => Promise<void> } };
      await db.prisma.$disconnect();
    } catch {
      // The database is not part of this path.
    }
  });

  test("app update does not retain parallel in-flight release bodies", async () => {
    await assertUnboundedRetention(APP_PATH, APP_REDIRECT);
  });

  test("system recovery does not retain parallel in-flight release bodies", async () => {
    await assertUnboundedRetention(SYSTEM_PATH, SYSTEM_REDIRECT);
  });

  test("app update rejects an object over the size cap before the stream ends", async () => {
    await assertOversizeRejected(APP_PATH);
  });

  test("system recovery rejects an object over the size cap before the stream ends", async () => {
    await assertOversizeRejected(SYSTEM_PATH);
  });

  test("app update redirects to the published file when the hash matches", async () => {
    await assertMatchingHashRedirects(APP_PATH, APP_REDIRECT);
  });

  test("system recovery redirects to the published file when the hash matches", async () => {
    await assertMatchingHashRedirects(SYSTEM_PATH, SYSTEM_REDIRECT);
  });

  test("app update does not redirect when the hash does not match", async () => {
    await assertMismatchDoesNotRedirect(APP_PATH);
  });

  test("system recovery does not redirect when the hash does not match", async () => {
    await assertMismatchDoesNotRedirect(SYSTEM_PATH);
  });
});

function stabilizeArrayBuffers(): number {
  let current = 0;
  let previous = -1;
  for (let attempt = 0; attempt < 6; attempt++) {
    gc();
    gc();
    current = process.memoryUsage().arrayBuffers;
    if (previous >= 0 && Math.abs(current - previous) < 64 * 1024) return current;
    previous = current;
  }
  return current;
}

async function assertUnboundedRetention(path: string, redirectTo: string): Promise<void> {
  releaseHeld();
  stabilizeArrayBuffers();
  const body = Buffer.alloc(RETENTION_OBJECT_BYTES, 0x61);
  mode = { kind: "hold", body, hashText: `${sha256(body)}\n` };
  const baseline = stabilizeArrayBuffers();
  let finished = 0;
  const requests = Array.from({ length: RETENTION_CONCURRENCY }, () =>
    getPublic(path).then((response) => {
      finished += 1;
      return response;
    }),
  );
  let responses: Response[] = [];
  try {
    await waitForHeld(RETENTION_CONCURRENCY, RETENTION_OBJECT_BYTES);
    const retained = await settledRetained(baseline);
    assert.equal(
      finished,
      0,
      "downloads finished before retention was measured, so the bodies were no longer in flight",
    );
    assert.ok(
      retained < MAX_RETAINED_RELEASE_BYTES,
      `retained ${retained} payload bytes while ${RETENTION_CONCURRENCY} downloads of ${RETENTION_OBJECT_BYTES} bytes were in flight; limit is ${MAX_RETAINED_RELEASE_BYTES}`,
    );
  } finally {
    releaseHeld();
    responses = await Promise.all(requests);
    stabilizeArrayBuffers();
  }
  for (const response of responses) {
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("location"), redirectTo);
  }
}

async function assertOversizeRejected(path: string): Promise<void> {
  mode = { kind: "oversize" };
  releaseHeld();
  const responsePromise = getPublic(path);
  try {
    const early = await Promise.race([
      responsePromise.then((response) => ({ kind: "response" as const, response })),
      waitForHeld(1, MAX_RELEASE_OBJECT_BYTES + 64 * 1024).then(() => ({ kind: "sent" as const })),
    ]);
    if (early.kind === "response") {
      assert.ok(
        early.response.status >= 400,
        `oversized object was accepted with status ${early.response.status}`,
      );
      assert.notEqual(early.response.status, 302);
      return;
    }
    const late = await Promise.race([
      responsePromise.then((response) => ({ kind: "response" as const, response })),
      delay(3000).then(() => ({ kind: "timeout" as const })),
    ]);
    assert.notEqual(
      late.kind,
      "timeout",
      `download kept reading past ${MAX_RELEASE_OBJECT_BYTES} bytes and did not reject while the storage stream was still open`,
    );
    if (late.kind === "response") {
      assert.ok(late.response.status >= 400, `oversized object was accepted with status ${late.response.status}`);
      assert.notEqual(late.response.status, 302);
    }
  } finally {
    releaseHeld();
    for (const item of held.splice(0, held.length)) {
      item.res.destroy();
    }
  }
}

async function assertMatchingHashRedirects(path: string, redirectTo: string): Promise<void> {
  const body = Buffer.from(`matching-${path}`);
  mode = { kind: "bytes", body, hashText: `${sha256(body)}\n` };
  const response = await getPublic(path);
  assert.equal(response.status, 302, await response.text());
  assert.equal(response.headers.get("location"), redirectTo);
}

async function assertMismatchDoesNotRedirect(path: string): Promise<void> {
  const body = Buffer.from(`mismatch-${path}`);
  mode = { kind: "bytes", body, hashText: `${"0".repeat(64)}\n` };
  const response = await getPublic(path);
  assert.notEqual(response.status, 302);
  assert.equal(response.headers.get("location"), null);
  assert.ok(response.status >= 400);
}
