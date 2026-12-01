import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import { exportJWK, SignJWT } from "jose";

// Stand-in for the Google authorization server the app discovers.
// Request and response shapes follow openid-client 5.6.5:
//   Issuer.discover GET /.well-known/openid-configuration (issuer.js)
//   client.grant POST token endpoint, client_secret_basic (client.js, helpers/client.js)
//   client.userinfo GET with Bearer access token (client.js requestResource)
//   validateJWT GET jwks_uri and require iss, sub, aud, exp, iat, RS256
// jose 5.2.4 createRemoteJWKSet GETs the URL passed by src/auth.ts.

export async function startIdentityProvider({
  httpPort,
  httpsPort,
  tls,
  clientId,
  clientSecret,
  subject,
  email,
  authorizeOrigin,
}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = await exportJWK(publicKey);
  jwk.kid = "adoption-test-key";
  jwk.alg = "RS256";
  jwk.use = "sig";
  const jwks = { keys: [jwk] };

  const codes = new Map();
  const accessTokens = new Map();
  const stats = { authorizations: 0, tokenExchanges: 0, userinfo: 0, jwks: 0 };

  const discovery = {
    issuer: "https://accounts.google.com",
    authorization_endpoint: `${authorizeOrigin}/authorize`,
    token_endpoint: `http://127.0.0.1:${httpPort}/token`,
    userinfo_endpoint: `http://127.0.0.1:${httpPort}/userinfo`,
    jwks_uri: `http://127.0.0.1:${httpPort}/jwks`,
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic"],
    scopes_supported: ["openid", "email", "profile"],
  };

  async function issueIdToken() {
    return new SignJWT({
      email,
      email_verified: true,
      name: "Victim Example",
    })
      .setProtectedHeader({ alg: "RS256", kid: jwk.kid })
      .setIssuer("https://accounts.google.com")
      .setSubject(subject)
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(privateKey);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });
  }

  async function handle(req, res) {
    const url = new URL(req.url, "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
      return sendJson(res, discovery);
    }
    if (req.method === "GET" && (url.pathname === "/jwks" || url.pathname === "/oauth2/v3/certs")) {
      stats.jwks += 1;
      return sendJson(res, jwks);
    }
    if (req.method === "GET" && url.pathname === "/authorize") {
      stats.authorizations += 1;
      const code = crypto.randomBytes(16).toString("hex");
      codes.set(code, {
        challenge: url.searchParams.get("code_challenge"),
        method: url.searchParams.get("code_challenge_method"),
        redirectUri: url.searchParams.get("redirect_uri"),
        clientId: url.searchParams.get("client_id"),
      });
      const back = new URL(url.searchParams.get("redirect_uri"));
      back.searchParams.set("code", code);
      back.searchParams.set("state", url.searchParams.get("state"));
      res.writeHead(302, { location: back.toString() });
      res.end();
      return;
    }
    if (req.method === "POST" && url.pathname === "/token") {
      const body = new URLSearchParams(await readBody(req));
      const stored = codes.get(body.get("code"));
      codes.delete(body.get("code"));
      if (!stored || stored.redirectUri !== body.get("redirect_uri")) {
        return sendJson(res, { error: "invalid_grant" }, 400);
      }
      if (stored.method !== "S256") {
        return sendJson(res, { error: "invalid_request" }, 400);
      }
      const digest = crypto.createHash("sha256").update(body.get("code_verifier")).digest("base64url");
      if (digest !== stored.challenge) {
        return sendJson(res, { error: "invalid_grant" }, 400);
      }
      if (!basicAuthMatches(req, clientId, clientSecret)) {
        return sendJson(res, { error: "invalid_client" }, 401);
      }
      if (body.get("grant_type") !== "authorization_code") {
        return sendJson(res, { error: "unsupported_grant_type" }, 400);
      }
      const accessToken = crypto.randomBytes(16).toString("hex");
      accessTokens.set(accessToken, subject);
      const idToken = await issueIdToken();
      stats.tokenExchanges += 1;
      return sendJson(res, {
        access_token: accessToken,
        id_token: idToken,
        token_type: "Bearer",
        expires_in: 3600,
      });
    }
    if (req.method === "GET" && url.pathname === "/userinfo") {
      const header = req.headers.authorization || "";
      const token = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
      if (accessTokens.get(token) !== subject) {
        res.writeHead(401);
        res.end();
        return;
      }
      stats.userinfo += 1;
      return sendJson(res, {
        sub: subject,
        email,
        email_verified: true,
        name: "Victim Example",
        picture: "https://example.test/victim.png",
      });
    }
    res.writeHead(404);
    res.end();
  }

  const httpServer = http.createServer(handle);
  const httpsServer = https.createServer(tls, handle);
  await listen(httpServer, httpPort);
  await listen(httpsServer, httpsPort);
  return {
    stats,
    async close() {
      await Promise.all([closeServer(httpServer), closeServer(httpsServer)]);
    },
  };
}

function basicAuthMatches(req, clientId, clientSecret) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Basic ")) return false;
  const decoded = Buffer.from(header.slice("Basic ".length), "base64").toString("utf8");
  return decoded === `${clientId}:${clientSecret}`;
}

function sendJson(res, body, status = 200) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, () => resolve());
  });
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}
