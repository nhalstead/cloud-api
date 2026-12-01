"use strict";

// Test-only preload. openid-client 5.6.5 and jose 5.2.4 both call
// https.request / https.get for Google's discovery document and JWKS.
// This forwards those two hosts to the local identity provider so the
// library code still runs. Every other host is left alone.

const http = require("http");
const https = require("https");
const { URL } = require("url");

const upstream = process.env.OIDC_IDP_HTTP;
if (!upstream) {
  throw new Error("OIDC_IDP_HTTP is required");
}

const originalRequest = https.request;
const originalGet = https.get;

function localHref(input) {
  const href = typeof input === "string" ? input : input && input.href;
  if (!href) return null;
  let parsed;
  try {
    parsed = new URL(href);
  } catch {
    return null;
  }
  if (parsed.hostname !== "accounts.google.com" && parsed.hostname !== "www.googleapis.com") {
    return null;
  }
  return new URL(parsed.pathname + parsed.search, upstream).href;
}

function withoutAgent(options) {
  if (!options || typeof options !== "object") return options;
  const rest = { ...options };
  delete rest.agent;
  return rest;
}

https.request = function request(url, options, callback) {
  const local = localHref(url);
  if (!local) return originalRequest.apply(this, arguments);
  if (typeof options === "function") {
    callback = options;
    options = undefined;
  }
  return http.request(local, withoutAgent(options), callback);
};

https.get = function get(url, options, callback) {
  const local = localHref(url);
  if (!local) return originalGet.apply(this, arguments);
  if (typeof options === "function") {
    callback = options;
    options = undefined;
  }
  return http.get(local, withoutAgent(options), callback);
};
