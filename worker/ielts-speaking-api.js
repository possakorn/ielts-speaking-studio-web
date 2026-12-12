// IELTS Speaking Studio – Cloudflare Worker
// Keep GitHub App credentials in Worker secrets, NEVER in this file.
// Deploy behind Cloudflare Access ("All traffic", account members restricted).
const REPOSITORY = "possakorn/ielts-speaking-studio";
const DATA_PATH = "data/speaking-data.json";
const GH = "https://api.github.com";
const headers = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "ielts-speaking-reader-worker" };

function textResponse(body, status = 200, type = "text/plain; charset=utf-8") {
  return new Response(body, {
    status,
    headers: { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
  });
}
function b64url(bytes) {
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function der(tag, bytes) {
  const n = bytes.length;
  const len = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
  return Uint8Array.from([tag, ...len, ...bytes]);
}
function pkcs8FromPem(pem) {
  const match = pem.match(/-----BEGIN (RSA )?PRIVATE KEY-----([\s\S]*?)-----END (RSA )?PRIVATE KEY-----/);
  if (!match || Boolean(match[1]) !== Boolean(match[3])) throw Error("Invalid PEM secret");
  const raw = Uint8Array.from(atob(match[2].replace(/\s/g, "")), c => c.charCodeAt(0));
  if (!match[1]) return raw; // already PKCS#8
  // Wrap GitHub's PKCS#1 RSA private key in an unencrypted PKCS#8 container.
  const algorithm = Uint8Array.from([0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00]);
  return der(0x30, Uint8Array.from([0x02,0x01,0x00,...algorithm,...der(0x04,raw)]));
}
async function appJwt(env) {
  if (!env.GITHUB_APP_ID || !env.GITHUB_PRIVATE_KEY) throw Error("Missing GITHUB_APP_ID or GITHUB_PRIVATE_KEY");
  const key = await crypto.subtle.importKey("pkcs8", pkcs8FromPem(env.GITHUB_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const now = Math.floor(Date.now()/1000);
  const encode = v => b64url(new TextEncoder().encode(JSON.stringify(v)));
  const head = encode({ alg: "RS256", typ: "JWT" });
  const claims = encode({ iat: now - 60, exp: now + 540, iss: String(env.GITHUB_APP_ID) });
  const unsigned = head + "." + claims;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned)));
  return unsigned + "." + b64url(signature);
}
async function github(url, bearer, options = {}) {
  let response;
  try {
    response = await fetch(url, {
      ...options, headers: { ...headers, Authorization: "Bearer " + bearer, ...(options.headers || {}) },
      // Supported on the configured compatibility date. Never follow redirects with credentials.
      redirect: "manual"
    });
  } catch (error) {
    // Distinguish a transport or request-configuration failure from a GitHub API response.
    throw new Error("GITHUB_FETCH_" + (error?.name === "TypeError" ? "TYPE_ERROR" : "OTHER"));
  }
  if (response.status >= 300 && response.status < 400)
    throw Error("GITHUB_REDIRECT_BLOCKED");
  if (!response.ok) throw Error("GitHub request failed (" + response.status + ")");
  try { return await response.json(); }
  catch { throw new Error("GITHUB_RESPONSE_PARSE"); }
}
async function atStage(stage, callback) {
  try { return await callback(); }
  catch (error) {
    // Stage only: never return GitHub responses, credentials, PEM material, or JWTs.
    console.error("IELTS stage failed:", stage, String(error?.name || "Error"));
    const status = String(error?.message || "").match(/^GitHub request failed \(([0-9]{3})\)$/)?.[1];
    const errorMessage = String(error?.message || "");
    const category = status ? "_HTTP_" + status
      : errorMessage === "GITHUB_FETCH_TYPE_ERROR" ? "_FETCH_TYPE_ERROR"
      : errorMessage === "GITHUB_FETCH_OTHER" ? "_FETCH_OTHER"
      : errorMessage === "GITHUB_RESPONSE_PARSE" ? "_RESPONSE_PARSE"
      : errorMessage === "GITHUB_REDIRECT_BLOCKED" ? "_REDIRECT_BLOCKED"
      : "_OTHER";
    throw new Error("STAGE_" + stage + category);
  }
}
async function loadPrivateFile(env, path) {
  if (!env.GITHUB_APP_ID || !env.GITHUB_PRIVATE_KEY) throw Error("Missing GITHUB_APP_ID or GITHUB_PRIVATE_KEY");
  const jwt = await atStage("APP_JWT", () => appJwt(env));
  const installation = await atStage("INSTALLATION_LOOKUP",
    () => github(GH + "/repos/" + REPOSITORY + "/installation", jwt));
  if (!Number.isInteger(installation.id)) throw Error("STAGE_INSTALLATION_ID");
  const installationToken = await atStage("INSTALLATION_TOKEN",
    () => github(GH + "/app/installations/" + installation.id + "/access_tokens",
      jwt, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ permissions: { contents: "read" } }) }));
  const file = await atStage("FILE_FETCH",
    () => github(GH + "/repos/" + REPOSITORY + "/contents/" + path, installationToken.token));
  return atStage("FILE_DECODE", async () => {
    if (file.encoding !== "base64" || !file.content) throw Error("Unexpected data format");
    const bytes = Uint8Array.from(atob(file.content.replace(/\s/g, "")), c => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  });
}
async function loadData(env) {
  return JSON.parse(await loadPrivateFile(env, DATA_PATH));
}
async function loadStudioHtml(env) {
  const html = await loadPrivateFile(env, "index.html");
  // The template lives only in the private repository. Its historical data must
  // come from the same-origin Access-protected API, not from a public asset.
  return html.replaceAll("./data/speaking-data.json", "/api/history")
    .replaceAll("data/speaking-data.json", "/api/history");
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (request.method !== "GET") return textResponse("Method not allowed", 405);
    if (path === "/") return Response.redirect(new URL("/dashboard", request.url).toString(), 302);
    if (path !== "/api/history" && path !== "/dashboard") return textResponse("Not found", 404);
    try {
      if (path === "/dashboard") {
        const html = await loadStudioHtml(env);
        const response = textResponse(html, 200, "text/html; charset=utf-8");
        response.headers.set("X-Frame-Options", "DENY");
        response.headers.set("Referrer-Policy", "no-referrer");
        return response;
      }
      const data = await loadData(env);
      return textResponse(JSON.stringify(data), 200, "application/json; charset=utf-8");
    } catch (error) {
      // Never reflect private keys, API tokens or GitHub response bodies.
      console.error("IELTS data retrieval failed:", String(error.message).slice(0,140));
      // Return an intentionally limited diagnostic. No secrets or response payloads are exposed.
      // This endpoint remains behind Cloudflare Access.
      const message = String(error?.message || "");
      const allowed = new Set([
        "APP_JWT", "INSTALLATION_LOOKUP", "INSTALLATION_ID",
        "INSTALLATION_TOKEN", "FILE_FETCH", "FILE_DECODE"
      ]);
      let code = "UNKNOWN";
      if (message.startsWith("Missing GITHUB_APP_ID")) code = "MISSING_APP_ID_OR_KEY";
      else if (message.startsWith("STAGE_")) {
        // Match the longest known stage prefix first, preserving safe error suffixes.
        const stage = [...allowed].sort((a, b) => b.length - a.length)
          .find(s => message === "STAGE_" + s || message.startsWith("STAGE_" + s + "_"));
        if (stage) {
          const suffix = message.slice(("STAGE_" + stage).length);
          code = /^(_HTTP_[0-9]{3}|_FETCH_TYPE_ERROR|_FETCH_OTHER|_RESPONSE_PARSE|_REDIRECT_BLOCKED|_OTHER)?$/.test(suffix)
            ? "STAGE_" + stage + suffix : "STAGE_" + stage;
        }
      }
      return textResponse(JSON.stringify({ ok: false, diagnostic: code, workerVersion: "2026-12-12-diagnostic-v6" }), 502, "application/json; charset=utf-8");
    }
  }
};
