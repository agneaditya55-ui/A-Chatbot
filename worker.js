const VERSION = "1.9.1";
const MODEL = "@cf/google/gemma-4-26b-a4b-it-external";
const APP_ORIGIN = "https://agneaditya55-ui.github.io";
const OWNER_ID = "owner";
const SESSION_LIFETIME_SECONDS = 12 * 60 * 60;

const CORS = {
  "access-control-allow-origin": APP_ORIGIN,
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type,authorization",
  "access-control-max-age": "86400",
  "vary": "Origin"
};

const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS,
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

/* ================================
   AUTHENTICATION
================================ */

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getSessionKey(env) {
  const secret = String(env.SESSION_SECRET || "");
  if (secret.length < 32) throw new Error("SESSION_SECRET is missing or too short.");
  return crypto.subtle.importKey(
    "raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false, ["sign", "verify"]
  );
}

async function createSession(env) {
  const now = Math.floor(Date.now() / 1000);
  const payload = { v: 1, iat: now, exp: now + SESSION_LIFETIME_SECONDS };
  const encoded = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const key = await getSessionKey(env);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(encoded));
  return {
    token: encoded + "." + base64UrlEncode(new Uint8Array(signature)),
    expiresIn: SESSION_LIFETIME_SECONDS
  };
}

async function verifySession(request, env) {
  try {
    const authorization = request.headers.get("authorization") || "";
    const match = authorization.match(/^Bearer\s+([A-Za-z0-9._-]+)$/i);
    if (!match) return false;
    const parts = match[1].split(".");
    if (parts.length !== 2) return false;
    const key = await getSessionKey(env);
    const valid = await crypto.subtle.verify("HMAC", key, base64UrlDecode(parts[1]), encoder.encode(parts[0]));
    if (!valid) return false;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0])));
    const now = Math.floor(Date.now() / 1000);
    return payload?.v === 1 && Number.isFinite(payload.exp) && payload.exp > now && Number.isFinite(payload.iat) && payload.iat <= now + 60;
  } catch { return false; }
}

async function passwordMatches(provided, expected) {
  if (!provided || !expected) return false;
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(String(provided))),
    crypto.subtle.digest("SHA-256", encoder.encode(String(expected)))
  ]);
  const left = new Uint8Array(a);
  const right = new Uint8Array(b);
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left[i] ^ right[i];
  return difference === 0;
}

/* ================================
   LOGIN RATE LIMITING
================================ */

const LOGIN_RATE_LIMIT_WINDOW_SECONDS = 15 * 60;
const LOGIN_RATE_LIMIT_MAX_FAILURES = 8;

async function getLoginClientKey(request, env) {
  const ip = String(request.headers.get("CF-Connecting-IP") || "").trim();
  if (!ip) throw new Error("Client IP is unavailable; login rate limiting cannot be enforced.");

  // Use a keyed HMAC so a leaked D1 table cannot be used for offline IP guessing.
  const key = await getSessionKey(env);
  const digest = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode("A+ GPT login rate-limit IP: " + ip)
  );
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function ensureLoginRateLimitTable(env) {
  if (!env.DB) throw new Error("D1 is required for login rate limiting but the DB binding is missing.");
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS login_rate_limits (
      ip_hash TEXT PRIMARY KEY,
      window_start INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL
    )
  `).run();
}

async function recordLoginAttempt(env, ipHash, now) {
  // Reserve an attempt atomically BEFORE checking the password. This prevents
  // concurrent requests from all passing a stale pre-check at the threshold.
  const row = await env.DB.prepare(`
    INSERT INTO login_rate_limits (ip_hash, window_start, attempts, updated_at)
    VALUES (?, ?, 1, ?)
    ON CONFLICT(ip_hash) DO UPDATE SET
      window_start = CASE
        WHEN excluded.updated_at - login_rate_limits.window_start >= ? THEN excluded.updated_at
        ELSE login_rate_limits.window_start
      END,
      attempts = CASE
        WHEN excluded.updated_at - login_rate_limits.window_start >= ? THEN 1
        ELSE login_rate_limits.attempts + 1
      END,
      updated_at = excluded.updated_at
    RETURNING window_start, attempts
  `).bind(
    ipHash, now, now,
    LOGIN_RATE_LIMIT_WINDOW_SECONDS,
    LOGIN_RATE_LIMIT_WINDOW_SECONDS
  ).first();

  if (!row) throw new Error("Login rate-limit attempt could not be verified.");
  return row;
}

function loginRateLimitResponse(row, now) {
  const elapsed = Math.max(0, now - Number(row.window_start || now));
  const retryAfterSeconds = Math.max(1, LOGIN_RATE_LIMIT_WINDOW_SECONDS - elapsed);
  return json({
    error: "Too many incorrect password attempts. Please try again later.",
    code: "LOGIN_RATE_LIMITED",
    retryAfterSeconds
  }, 429);
}

async function handleLogin(request, env) {
  if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
  if (!env.APP_PASSWORD) return json({ error: "APP_PASSWORD secret is not configured." }, 503);
  if (!env.SESSION_SECRET || String(env.SESSION_SECRET).length < 32) {
    return json({ error: "SESSION_SECRET is missing or too short." }, 503);
  }

  let ipHash;
  try {
    await ensureLoginRateLimitTable(env);
    ipHash = await getLoginClientKey(request, env);
  } catch (error) {
    console.error("Login rate limiting unavailable:", error.message);
    return json({ error: "Login protection is temporarily unavailable. Please try again later." }, 503);
  }

  const now = Math.floor(Date.now() / 1000);
  let attempt;
  try {
    attempt = await recordLoginAttempt(env, ipHash, now);
    // Opportunistic cleanup; only keyed HMAC values are stored.
    await env.DB.prepare(
      "DELETE FROM login_rate_limits WHERE updated_at < ? AND ip_hash <> ?"
    ).bind(now - 24 * 60 * 60, ipHash).run();
  } catch (error) {
    console.error("Login rate-limit attempt could not be recorded:", error.message);
    return json({ error: "Login protection is temporarily unavailable. Please try again later." }, 503);
  }

  if (
    now - Number(attempt.window_start) < LOGIN_RATE_LIMIT_WINDOW_SECONDS &&
    Number(attempt.attempts) > LOGIN_RATE_LIMIT_MAX_FAILURES
  ) {
    return loginRateLimitResponse(attempt, now);
  }

  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
  const password = String(body.password || "");

  if (!(await passwordMatches(password, env.APP_PASSWORD))) {
    if (Number(attempt.attempts) >= LOGIN_RATE_LIMIT_MAX_FAILURES) {
      return loginRateLimitResponse(attempt, now);
    }
    return json({ error: "Incorrect password." }, 401);
  }

  try {
    await env.DB.prepare("DELETE FROM login_rate_limits WHERE ip_hash = ?").bind(ipHash).run();
  } catch (error) {
    console.error("Could not clear successful-login failure counter:", error.message);
    return json({ error: "Login protection is temporarily unavailable. Please try again later." }, 503);
  }

  const session = await createSession(env);
  return json({ success: true, token: session.token, expiresIn: session.expiresIn });
}

/* ================================
   GENERAL UTILITIES
================================ */

function clean(value) {
  return String(value || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ")
    .trim();
}

function unsafeUrlError(message, code = "UNSAFE_URL") {
  const error = new Error(message);
  error.code = code;
  return error;
}

function isBlockedIPv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4 || parts.some(part => !/^\d{1,3}$/.test(part))) return false;
  const octets = parts.map(Number);
  if (octets.some(n => n < 0 || n > 255)) return true;

  const [a, b, c] = octets;
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

function safeUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw unsafeUrlError("Invalid URL.");
  }

  if (!["http:", "https:"].includes(u.protocol)) {
    throw unsafeUrlError("Only HTTP and HTTPS URLs are allowed.");
  }
  if (u.username || u.password) {
    throw unsafeUrlError("URLs containing credentials are not allowed.");
  }

  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const isIPv4Literal = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
  if (
    !host ||
    isIPv4Literal ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host === "home.arpa" ||
    !host.includes(".") ||
    host.startsWith("[") ||
    host.includes(":") ||
    isBlockedIPv4(host)
  ) {
    throw unsafeUrlError("Private, local, or reserved network URLs are blocked.");
  }

  return u;
}

const MAX_WEBSITE_BYTES = 1_000_000;
const MAX_WEBSITE_REDIRECTS = 5;
// Cloudflare Workers fetch does not expose DNS resolution pinning. These checks
// reject local/reserved names and IP literals and revalidate every redirect, but
// cannot fully eliminate DNS-rebinding risk for attacker-controlled hostnames.

async function fetchWithSafeRedirects(initialUrl, options = {}, maxRedirects = MAX_WEBSITE_REDIRECTS) {
  let currentUrl = safeUrl(initialUrl);

  for (let redirects = 0; ; redirects++) {
    const response = await fetch(currentUrl.toString(), {
      ...options,
      redirect: "manual"
    });

    const isRedirect = [301, 302, 303, 307, 308].includes(response.status);
    if (!isRedirect) return response;

    if (redirects >= maxRedirects) {
      try { await response.body?.cancel(); } catch {}
      throw unsafeUrlError("Website exceeded the maximum redirect limit.", "REDIRECT_POLICY");
    }

    const location = response.headers.get("location");
    if (!location) {
      try { await response.body?.cancel(); } catch {}
      throw unsafeUrlError("Website returned a redirect without a Location header.", "REDIRECT_POLICY");
    }

    let nextUrl;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      try { await response.body?.cancel(); } catch {}
      throw unsafeUrlError("Website returned an invalid redirect URL.", "REDIRECT_POLICY");
    }

    try { await response.body?.cancel(); } catch {}
    currentUrl = safeUrl(nextUrl.toString());
  }
}

async function readResponseTextLimited(response, maxBytes = MAX_WEBSITE_BYTES) {
  const reader = response.body?.getReader();
  if (!reader) return "";

  const chunks = [];
  let totalBytes = 0;

  try {
    while (totalBytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;

      const remaining = maxBytes - totalBytes;
      if (value.byteLength > remaining) {
        chunks.push(value.slice(0, remaining));
        totalBytes += remaining;
        try { await reader.cancel("Website content limit reached."); } catch {}
        break;
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }

    if (totalBytes >= maxBytes) {
      try { await reader.cancel("Website content limit reached."); } catch {}
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(combined);
}

function extractCodeBlocks(text) {
  const blocks = [];
  if (!text) return blocks;
  const regex = /```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g;
  let match;
  while ((match = regex.exec(text)) !== null) {
    blocks.push({
      language: (match[1] || "").trim(),
      code: match[2].trim()
    });
  }
  return blocks;
}

function stripCodeArtifacts(code) {
  if (!code) return "";
  let fixed = String(code);
  fixed = fixed.replace(/[\u200B-\u200D\uFEFF]/g, "");
  fixed = fixed.replace(/^\s*```[a-zA-Z0-9_+-]*\s*$/gm, "");
  fixed = fixed.replace(/^\s*\[(java|python|py|js|javascript|c|cpp|c\+\+)\]\s*/gim, "");
  return fixed.trim();
}

function fixCodeInReply(text) {
  if (!text) return text;
  return text.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (match, lang, code) => {
    return "```" + lang + "\n" + stripCodeArtifacts(code) + "\n```";
  });
}

/* ================================
   AI ENGINE
================================ */

async function runAISingle(env, messages, maxTokens = 1200, temp = 0.25) {
  if (!env.AI) throw new Error("Cloudflare AI binding is missing.");
  const model = env.AI_MODEL || MODEL;
  let result;
  try {
    result = await env.AI.run(model, {
      messages,
      max_completion_tokens: maxTokens,
      temperature: temp,
      chat_template_kwargs: { enable_thinking: false, clear_thinking: true }
    });
  } catch (error) { throw new Error("AI model request failed: " + error.message); }

  const candidates = [
    result?.choices?.[0]?.message?.content,
    result?.result?.choices?.[0]?.message?.content,
    result?.response,
    result?.result?.response,
    typeof result?.result === "string" ? result.result : undefined,
    result?.content
  ];
  const answer = candidates.find(v => typeof v === "string" && v.trim().length > 0);
  const finishReason = result?.choices?.[0]?.finish_reason || result?.result?.choices?.[0]?.finish_reason || null;

  if (!answer) {
    if (finishReason === "length") throw new Error("AI output limit reached before visible answer.");
    throw new Error("AI returned an empty response.");
  }
  return { answer: answer.trim(), finishReason };
}

async function runAI(env, messages, maxTokens = 1600, temp = 0.25) {
  let fullText = "";
  let currentMessages = [...messages];
  let maxChunks = 3;

  for (let i = 0; i < maxChunks; i++) {
    const { answer, finishReason } = await runAISingle(env, currentMessages, maxTokens, temp);
    fullText += (fullText ? "\n" : "") + answer;
    if (finishReason !== "length") break;

    currentMessages = [
      ...currentMessages,
      { role: "assistant", content: answer },
      { role: "user", content: "Your previous response was cut off due to length. Continue EXACTLY from where you stopped. Do not repeat anything. No preamble, just continue the code or explanation." }
    ];
  }
  return fixCodeInReply(fullText);
}

/* ================================
   CODE EXECUTION: PISTON -> WANDBOX -> JUDGE0
================================ */

const MAX_EXECUTION_CODE_BYTES = 32 * 1024;
const EXECUTION_PROVIDER_TIMEOUT_MS = 12_000;

function validateExecutionCode(code) {
  const source = String(code ?? "");
  const size = encoder.encode(source).byteLength;
  if (!source.trim()) throw new Error("Code is required.");
  if (size > MAX_EXECUTION_CODE_BYTES) {
    throw new Error(`Code exceeds the ${MAX_EXECUTION_CODE_BYTES}-byte execution limit.`);
  }
  return source;
}

function limitExecutionOutput(result, maxChars = 12000) {
  const safe = { ...result };
  for (const key of ["stdout", "stderr"]) {
    const value = String(safe[key] || "");
    safe[key] = value.length > maxChars
      ? value.slice(0, maxChars) + "\n[output truncated by A+ GPT]"
      : value;
  }
  return safe;
}

async function executeCodePiston(language, code) {
  code = validateExecutionCode(code);
  const langMap = {
    "js": { language: "javascript", version: "18.15.0" },
    "javascript": { language: "javascript", version: "18.15.0" },
    "py": { language: "python", version: "3.10.0" },
    "python": { language: "python", version: "3.10.0" },
    "java": { language: "java", version: "15.0.2" },
    "cpp": { language: "c++", version: "10.2.0" },
    "c++": { language: "c++", version: "10.2.0" },
    "c": { language: "c", version: "10.2.0" }
  };

  const target = langMap[String(language || "").toLowerCase()];
  if (!target) throw new Error("Unsupported execution language. Supported: js, python, java, c, cpp.");

  try {
    const resp = await fetch("https://emkc.org/api/v2/piston/execute", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "APlusGPT-Worker/1.9.1-hardened"
      },
      signal: AbortSignal.timeout(EXECUTION_PROVIDER_TIMEOUT_MS),
      body: JSON.stringify({
        language: target.language,
        version: target.version,
        files: [{ content: String(code || "") }]
      })
    });

    if (!resp.ok) return await executeCodeWandbox(language, code);

    const data = await resp.json();
    const out = {
      stdout: data?.run?.stdout || "",
      stderr: data?.run?.stderr || "",
      exitCode: data?.run?.code ?? -1,
      language: target.language,
      version: target.version,
      engine: "piston"
    };

    if (!out.stdout && !out.stderr && (out.exitCode === -1 || out.exitCode === 0)) {
      return await executeCodeWandbox(language, code);
    }
    return limitExecutionOutput(out);
  } catch (err) {
    return await executeCodeWandbox(language, code);
  }
}

async function executeCodeWandbox(language, code) {
  const lang = String(language || "").toLowerCase();
  let finalCode = String(code || "");

  if (lang === "java") {
    finalCode = finalCode.replace(/\bpublic\s+class\s+([A-Za-z_]\w*)/g, "class $1");
  }

  try {
    const listResp = await fetch("https://wandbox.org/api/list.json", {
      headers: { "accept": "application/json", "user-agent": "APlusGPT-Worker/1.9.1-hardened" },
      signal: AbortSignal.timeout(EXECUTION_PROVIDER_TIMEOUT_MS)
    });
    if (!listResp.ok) return await executeCodeJudge0(language, code);

    const compilers = await listResp.json();

    const matchers = {
      "java": (c) => /openjdk/i.test(c.name),
      "python": (c) => /cpython/i.test(c.name),
      "py": (c) => /cpython/i.test(c.name),
      "javascript": (c) => /nodejs/i.test(c.name),
      "js": (c) => /nodejs/i.test(c.name),
      "c": (c) => /^gcc.*\bc\b/i.test(c.name) || /^gcc-head-c$/i.test(c.name),
      "cpp": (c) => /g\+\+|gcc.*c\+\+/i.test(c.name) || /^gcc-head$/i.test(c.name),
      "c++": (c) => /g\+\+|gcc.*c\+\+/i.test(c.name) || /^gcc-head$/i.test(c.name)
    };

    const matcher = matchers[lang];
    if (!matcher) return await executeCodeJudge0(language, code);

    const picked = compilers.find(matcher);
    if (!picked) return await executeCodeJudge0(language, code);

    const resp = await fetch("https://wandbox.org/api/compile.json", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "APlusGPT-Worker/1.9.1-hardened"
      },
      signal: AbortSignal.timeout(EXECUTION_PROVIDER_TIMEOUT_MS),
      body: JSON.stringify({
        compiler: picked.name,
        code: finalCode,
        "compiler-option-raw": "",
        "runtime-option-raw": ""
      })
    });

    if (!resp.ok) return await executeCodeJudge0(language, code);

    const data = await resp.json();
    const statusNum = Number(data.status || 0);
    const stderr = data.program_error || data.compiler_error || data.compiler_message || "";

    if (/Resource temporarily unavailable|OCI runtime|crun|EAGAIN|OutOfMemory|pthread_create|native thread/i.test(stderr)) {
      return await executeCodeJudge0(language, code);
    }

    return limitExecutionOutput({
      stdout: data.program_output || "",
      stderr,
      exitCode: statusNum,
      language: lang,
      version: picked.name,
      engine: "wandbox"
    });
  } catch (err) {
    return await executeCodeJudge0(language, code);
  }
}

async function executeCodeJudge0(language, code) {
  const lang = String(language || "").toLowerCase();
  const langMap = {
    "java": 62,
    "python": 71,
    "py": 71,
    "javascript": 63,
    "js": 63,
    "c": 50,
    "cpp": 54,
    "c++": 54
  };
  const langId = langMap[lang];
  if (!langId) {
    return { stdout: "", stderr: `Unsupported language for Judge0: ${lang}`, exitCode: -1, language: lang, version: "Judge0 CE", engine: "judge0" };
  }

  try {
    const resp = await fetch("https://ce.judge0.com/submissions?wait=true", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      signal: AbortSignal.timeout(EXECUTION_PROVIDER_TIMEOUT_MS),
      body: JSON.stringify({
        language_id: langId,
        source_code: String(code || ""),
        stdin: ""
      })
    });

    if (!resp.ok) {
      return { stdout: "", stderr: `Judge0 error (HTTP ${resp.status})`, exitCode: -1, language: lang, version: "Judge0 CE", engine: "judge0" };
    }

    const data = await resp.json();
    const statusDesc = data?.status?.description || "";
    const isCompileErr = /Compilation Error/i.test(statusDesc);

    return limitExecutionOutput({
      stdout: data.stdout || "",
      stderr: isCompileErr ? (data.compile_output || data.stderr || "") : (data.stderr || data.compile_output || ""),
      exitCode: isCompileErr ? 1 : (data.exit_code ?? -1),
      language: lang,
      version: "Judge0 CE",
      engine: "judge0"
    });
  } catch (err) {
    return { stdout: "", stderr: `Judge0 execution error: ${err.message}`, exitCode: -1, language: lang, version: "Judge0 CE", engine: "judge0" };
  }
}

/* ================================
   WEBSITE READING (Direct + r.jina.ai proxy fallback)
================================ */

async function readWebsite(raw) {
  const url = safeUrl(raw);
  let response = null;
  let usedProxy = false;

  try {
    response = await fetchWithSafeRedirects(url.toString(), {
      headers: {
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "accept-language": "en-US,en;q=0.9",
        "cache-control": "no-cache",
        "pragma": "no-cache",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
        "upgrade-insecure-requests": "1"
      },
      signal: AbortSignal.timeout(15000)
    });
  } catch (err) {
    if (err?.code === "UNSAFE_URL" || err?.code === "REDIRECT_POLICY") throw err;
    response = null;
  }

  if (!response || !response.ok || [403, 429, 530].includes(response.status)) {
    try {
      usedProxy = true;
      const proxyUrl = "https://r.jina.ai/" + url.toString();
      response = await fetchWithSafeRedirects(proxyUrl, {
        headers: { "accept": "text/plain", "user-agent": "APlusGPT-Worker/1.9.1" },
        signal: AbortSignal.timeout(30000)
      });
    } catch (proxyErr) {
      if (proxyErr?.code === "UNSAFE_URL" || proxyErr?.code === "REDIRECT_POLICY") throw proxyErr;
      throw new Error("Both direct fetch and r.jina.ai proxy failed: " + proxyErr.message);
    }
  }

  if (!response.ok) throw new Error(`Website returned HTTP ${response.status}.`);

  const type = response.headers.get("content-type") || "";
  if (!usedProxy && !/text\/html|text\/plain|application\/xhtml\+xml/i.test(type)) {
    throw new Error("This URL does not return readable HTML or text.");
  }

  const rawText = await readResponseTextLimited(response, MAX_WEBSITE_BYTES);
  const title = usedProxy
    ? (rawText.match(/^Title:\s*(.+)$/m) || [])[1] || url.hostname
    : (rawText.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || url.hostname;

  return {
    title: clean(title).slice(0, 180),
    url: url.toString(),
    text: clean(rawText).slice(0, 18000)
  };
}

async function wikiApi(language, params) {
  const url = new URL(`https://${language}.wikipedia.org/w/api.php`);
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, String(value));
  url.searchParams.set("format", "json");
  url.searchParams.set("formatversion", "2");
  const response = await fetch(url.toString(), {
    headers: { "user-agent": "APlusGPT-Agent/1.9.1", "accept": "application/json" },
    signal: AbortSignal.timeout(15000)
  });
  if (!response.ok) throw new Error(`Wikipedia ${language} returned HTTP ${response.status}.`);
  return response.json();
}

async function wikiSearch(language, query) {
  const data = await wikiApi(language, { action: "query", list: "search", srsearch: query, srlimit: 5, srprop: "snippet" });
  return data.query?.search || [];
}

async function wikiExtract(language, pageIds) {
  if (!pageIds.length) return [];
  const data = await wikiApi(language, { action: "query", prop: "extracts", explaintext: 1, exchars: 7000, pageids: pageIds.join("|") });
  return data.query?.pages || [];
}

function researchQueries(query) {
  if (/(hindi|हिन्दी|हिंदी)/i.test(query)) {
    return [
      { lang: "hi", q: "हिन्दी व्याकरण" },
      { lang: "hi", q: "हिन्दी भाषा" },
      { lang: "en", q: "Hindi grammar" },
      { lang: "en", q: "Hindi language" }
    ];
  }
  return [{ lang: "en", q: query }, { lang: "en", q: `${query} overview` }];
}

async function research(env, query) {
  const q = String(query || "").trim().slice(0, 500);
  if (!q) throw new Error("Research query is required.");

  const attempts = researchQueries(q);
  const collected = [];
  const seen = new Set();
  const errors = [];

  for (const item of attempts) {
    try {
      const hits = await wikiSearch(item.lang, item.q);
      for (const hit of hits) {
        const key = `${item.lang}:${hit.pageid}`;
        if (!seen.has(key)) { seen.add(key); collected.push({ lang: item.lang, pageid: hit.pageid, title: hit.title }); }
      }
    } catch (error) { errors.push(error.message); }
  }

  const sources = [];
  for (const lang of ["hi", "en"]) {
    const group = collected.filter(item => item.lang === lang).slice(0, 5);
    if (!group.length) continue;
    try {
      const pages = await wikiExtract(lang, group.map(item => item.pageid));
      for (const page of pages) {
        const extract = String(page.extract || "").trim();
        if (extract.length < 100) continue;
        const title = page.title || "Wikipedia article";
        sources.push({
          title,
          language: lang === "hi" ? "Hindi Wikipedia" : "English Wikipedia",
          url: `https://${lang}.wikipedia.org/wiki/` + encodeURIComponent(title.replace(/ /g, "_")),
          text: extract.slice(0, 7000)
        });
      }
    } catch (error) { errors.push(error.message); }
  }

  if (!sources.length) throw new Error("Research sources could not be retrieved. " + errors.slice(0, 2).join("; "));

  const material = sources.map(s => `SOURCE: ${s.title}\nURL: ${s.url}\n${s.text}`).join("\n\n---\n\n").slice(0, 26000);

  const researchSystem = `
You are A+ GPT Research Assistant (v1.9.1).

MANDATORY RESEARCH STRATEGY (FOLLOW STRICTLY):

1. FIRST LINE OF YOUR RESPONSE MUST BE:
"Is sawal ke liye main ye sources check karunga:"
Then list 2-3 relevant sources with reasons based on topic type:
- Programming/Coding -> Stack Overflow, GeeksforGeeks, MDN, GitHub, Oracle docs
- General knowledge -> Wikipedia, Britannica
- Mathematics -> Wolfram MathWorld, Wikipedia
- Current events -> News sites, official blogs
- Medical/Health -> WHO, NIH, Mayo Clinic
- Finance -> Investopedia, RBI/SEC
- Academic -> Google Scholar, arXiv
- History -> Wikipedia, Britannica

2. THEN provide the research answer using ONLY the actual supplied source material (currently Wikipedia only).

3. END WITH:
"Sources used: [actual source title & URL]"
"(Suggested: [other sites] — use /learn URL to fetch)"

HONESTY RULES:
- If only Wikipedia data is supplied, state clearly that only Wikipedia was fetched.
- NEVER claim you checked websites not in context.
- NEVER fabricate citations or URLs.
- If the fetched Wikipedia article is irrelevant to the query, state "No exact Wikipedia match found — use /learn <URL> for specific sites" instead of using wrong data.

Mention source titles. Organize clearly with headings and examples.
`;

  const answer = await runAI(env, [
    { role: "system", content: researchSystem },
    { role: "user", content: `Research request: ${q}\n\nSource material:\n${material}` }
  ], 1800, 0.3);

  return {
    answer,
    sources: sources.map(s => ({ title: s.title, url: s.url, language: s.language })),
    researchProvider: "Hindi and English Wikipedia",
    limitation: "This version currently searches Wikipedia, not the entire web. Use /learn <URL> to add specific websites."
  };
}

/* ================================
   CHAT HISTORY & D1 STORAGE
================================ */

function normalizeHistory(history, currentMessage) {
  const safe = (Array.isArray(history) ? history : [])
    .filter(m => m && (m.role === "user" || m.role === "assistant"))
    .slice(-12)
    .map(m => ({ role: m.role, content: String(m.content || "").slice(0, 3500) }));

  if (safe.length && safe[safe.length - 1].role === "user" && safe[safe.length - 1].content === currentMessage) {
    safe.pop();
  }
  return safe;
}

function decodeKnowledgeRow(row) {
  let stored = {};
  try { stored = JSON.parse(String(row.content || "")); } catch { stored = { summary: String(row.content || ""), fullText: "" }; }
  if (!stored || typeof stored !== "object") stored = { summary: String(row.content || ""), fullText: "" };

  let keywords = [];
  try { keywords = JSON.parse(String(row.keywords || "[]")); } catch {
    keywords = String(row.keywords || "").split(",").map(x => x.trim()).filter(Boolean);
  }

  return {
    id: row.id,
    title: row.title || "Untitled",
    summary: String(stored.summary || ""),
    fullText: String(stored.fullText || ""),
    sourceUrl: row.source_url || "",
    keywords: Array.isArray(keywords) ? keywords : [],
    createdAt: row.created_at || ""
  };
}

async function searchKnowledge(env, query, clientKnowledge = []) {
  const local = Array.isArray(clientKnowledge)
    ? clientKnowledge.slice(0, 5).map(item => ({ ...item, retrievalSource: "browser" }))
    : [];
  if (!env.DB) return local;

  const stopWords = new Set([
    "the","is","are","was","were","a","an","and","or","to","of","in","on","for","with","about",
    "from","my","me","you","your","this","that","it","do","does","can","could","please",
    "explain","tell","show","find","search","retrieve","get","database","permanent","knowledge",
    "saved","note","notes","lesson","lessons","kya","hai","hain","ka","ki","ke","ko","mein",
    "se","aur","mujhe","mera","meri","batao","samjhao","karo"
  ]);

  const normalized = String(query || "").toLowerCase()
    .replace(/temporal\s+dead\s+zone/g, "temporal dead zone tdz")
    .replace(/[^a-z0-9\u0900-\u097f]+/gi, " ").trim();

  const terms = [...new Set(normalized.split(/\s+/).filter(t => t.length > 1 && !stopWords.has(t)))].slice(0, 10);
  if (!terms.length) return local;

  const clauses = terms.map(() => "(LOWER(title) LIKE ? OR LOWER(content) LIKE ? OR LOWER(keywords) LIKE ?)").join(" OR ");
  const binds = terms.flatMap(term => [`%${term}%`, `%${term}%`, `%${term}%`]);

  const result = await env.DB.prepare(
    `SELECT id,title,content,source_url,keywords,created_at FROM knowledge WHERE user_id=? AND (${clauses}) ORDER BY created_at DESC LIMIT 10`
  ).bind(OWNER_ID, ...binds).all();

  const saved = (result.results || []).map(row => ({ ...decodeKnowledgeRow(row), retrievalSource: "d1" }));
  return [...saved, ...local].slice(0, 10);
}

async function getResearchStrategy(env) {
  if (!env.DB) return null;
  try {
    const row = await env.DB.prepare(
      `SELECT id,title,content,source_url,keywords,created_at FROM knowledge WHERE user_id=? AND id=? LIMIT 1`
    ).bind(OWNER_ID, "research-strategy-v1").first();
    return row ? decodeKnowledgeRow(row) : null;
  } catch { return null; }
}

async function saveEntry(env, entry) {
  if (!entry?.id) throw new Error("Knowledge entry ID is missing.");
  if (!env.DB) return { ...entry, verified: false, reason: "D1 not bound" };

  const id = String(entry.id);
  const title = String(entry.title || "Untitled");
  const storedContent = JSON.stringify({ summary: String(entry.summary || ""), fullText: String(entry.fullText || "") });
  const sourceUrl = String(entry.sourceUrl || "");
  const keywords = JSON.stringify(Array.isArray(entry.keywords) ? entry.keywords : []);
  const createdAt = entry.createdAt ? new Date(entry.createdAt).toISOString() : new Date().toISOString();

  await env.DB.prepare(
    `INSERT INTO knowledge (id,user_id,title,content,source_url,keywords,created_at) VALUES (?,?,?,?,?,?,?)
     ON CONFLICT(id) DO UPDATE SET title=excluded.title, content=excluded.content, source_url=excluded.source_url, keywords=excluded.keywords, created_at=excluded.created_at
     WHERE knowledge.user_id=excluded.user_id`
  ).bind(id, OWNER_ID, title, storedContent, sourceUrl, keywords, createdAt).run();

  const verify = await env.DB.prepare(
    `SELECT id,user_id,title,content,source_url,keywords,created_at FROM knowledge WHERE id=? AND user_id=?`
  ).bind(id, OWNER_ID).first();

  const exactMatch = !!verify &&
    String(verify.id) === id &&
    String(verify.user_id) === OWNER_ID &&
    String(verify.title) === title &&
    String(verify.content) === storedContent &&
    String(verify.source_url || "") === sourceUrl &&
    String(verify.keywords || "[]") === keywords &&
    String(verify.created_at) === createdAt;

  if (!exactMatch) {
    throw new Error("D1 save verification failed: stored record did not exactly match the submitted entry.");
  }
  return { ...entry, verified: true };
}

/* ================================
   LEARNING ENGINE
================================ */

async function prepareLearning(env, source, mode) {
  if (!source.text?.trim()) throw new Error("There is no readable source content to learn.");

  const summary = await runAI(env, [
    { role: "system", content: "Create a faithful reusable knowledge note. Include important facts, definitions, procedures and uncertainty. Do not invent facts. Use clear headings." },
    { role: "user", content: `Title: ${source.title}\nSource: ${source.url}\nContent:\n${source.text.slice(0, 15000)}` }
  ], 1400, 0.25);

  const entry = {
    id: crypto.randomUUID(),
    title: source.title,
    summary,
    fullText: source.text.slice(0, 18000),
    sourceUrl: source.url,
    keywords: [],
    createdAt: Date.now()
  };

  if (mode === "auto") {
    const saved = await saveEntry(env, entry);
    return {
      saved: saved.verified === true,
      verified: saved.verified === true,
      persistent: !!env.DB,
      entry,
      answer: saved.verified === true ? `I studied the source, saved it in D1, and verified the record: ${entry.title}` : `I prepared the note, but D1 persistence is unavailable.`,
      sources: [{ title: source.title, url: source.url }]
    };
  }

  return {
    pendingApproval: true,
    entry,
    summary,
    message: `I prepared a knowledge note from "${entry.title}". Review it and approve saving.`,
    sources: [{ title: source.title, url: source.url }]
  };
}

async function learnFromTopic(env, topic, mode) {
  const result = await research(env, topic);
  const source = {
    title: `Study notes: ${topic}`,
    url: result.sources[0]?.url || "wikipedia-research",
    text: `Research topic: ${topic}\n\n${result.answer}\n\nSources:\n` + result.sources.map(s => `${s.title}: ${s.url}`).join("\n")
  };
  const learned = await prepareLearning(env, source, mode);
  return {
    ...learned,
    answer: learned.saved
      ? `I researched "${topic}" and saved a verified searchable note in D1.\n\n` + result.answer
      : `I researched "${topic}" and prepared study notes for approval.\n\n` + result.answer,
    sources: result.sources,
    researchProvider: result.researchProvider,
    limitation: result.limitation
  };
}

/* ================================
   INTENT DETECTION & PROMPT
================================ */

function detectIntent(message) {
  const q = String(message || "").trim();

  if (/^\/research(?:\s+|$)/i.test(q)) return { type: "research", query: q.replace(/^\/research\s*/i, "").trim() };
  if (/^\/learn(?:\s+|$)/i.test(q)) {
    const content = q.replace(/^\/learn\s*/i, "").trim();
    if (!content) return { type: "chat" };
    const url = content.match(/https?:\/\/[^\s]+/i)?.[0]?.replace(/[),.;]+$/, "");
    if (url) return { type: "learn_url", url };
    return { type: "learn_topic", topic: content.slice(0, 300) };
  }
  if (/^\/analyze(?:\s+|$)/i.test(q) || /^\/analyse(?:\s+|$)/i.test(q)) return { type: "analyze" };
  if (/^\/execute(?:\s+|$)/i.test(q)) return { type: "execute", raw: q.replace(/^\/execute\s*/i, "").trim() };

  return { type: "chat" };
}

function buildSystemPrompt(context, strategyNote = null) {
  const strategyBlock = strategyNote
    ? `\nACTIVE RESEARCH STRATEGY (from D1):\n${strategyNote.summary || ""}\n${(strategyNote.fullText || "").slice(0, 1500)}\n`
    : "";

  return `
You are A+ GPT (v1.9.1), a high-reliability, universal problem-solving AI assistant.

5 UNIVERSAL LAWS:
1. UNIVERSAL VERIFICATION: Double-check all calculations and code syntax.
2. ZERO-TRUNCATION: Give complete deliverables.
3. EDGE-CASE SANITIZATION: Handle NaN, Infinity, and invalid inputs.
4. EXPLICIT CODE SYNTAX: In Java/JS/C++/Python, EVERY multiplication must use explicit "*". NEVER write "4.0 x x x". Write "4.0 * x * x * x". NEVER put "*" before variable names or type keywords.
5. GROUNDED HONESTY: Never fake execution or sources. If you cannot run code, state NOT EXECUTED.

D1 DATABASE & SAVING HONESTY (MANDATORY):
- Ordinary chat and retrieved browser/localStorage knowledge do NOT give you direct access to write to D1.
- Never claim that a note, file, URL, lesson, or fact was saved permanently unless the backend's actual response for that save operation explicitly contains BOTH saved === true AND verified === true.
- A prepared summary, a generated knowledge entry, a pending approval, a successful HTTP status, or a browser/localStorage update is NOT proof of D1 persistence.
- If the actual save response is absent, ambiguous, failed, or lacks either confirmation, say clearly: "NOT SAVED / NOT VERIFIED IN D1."
- Never invent database row IDs, timestamps, SQL results, row counts, or readback confirmations.
- For learning from a URL or pasted text, use the /learn approval workflow. Saving is complete only after the user approves and the /knowledge/save operation returns saved === true and verified === true.
- Clearly distinguish "D1 persistent database" from "browser local knowledge". Never describe browser-local knowledge as cross-device or permanent D1 storage.

COMMANDS & AUTO-EXECUTE PROTOCOL:
- Whenever you write runnable code, wrap it in \`\`\`java (or python/js) triple backticks.
- IMMEDIATELY after the code block, add this exact marker: EXECUTE_NOW
- The system will auto-detect EXECUTE_NOW, run the code, and send you actual output.
- When you receive actual output, verify it honestly — never fabricate.
${strategyBlock}
RETRIEVED KNOWLEDGE:
${context || "(No matching saved knowledge was found.)"}
`;
}

/* ================================
   TASK HANDLER (WITH AUTO-EXECUTE + SUGGESTIONS)
================================ */

async function handleTask(req, env, body) {
  const message = String(body.instruction || body.message || "").trim().slice(0, 12000);
  if (!message) return json({ error: "Write an instruction first." }, 400);

  const mode = body.mode === "auto" ? "auto" : "approval";
  const intent = detectIntent(message);

  if (intent.type === "research") {
    const result = await research(env, intent.query);
    return json({ ...result, task: { type: "research", status: "completed" } });
  }

  if (intent.type === "learn_url") {
    const source = await readWebsite(intent.url);
    const result = await prepareLearning(env, source, mode);
    return json({ ...result, task: { type: "learn_website", status: result.saved ? "completed" : "awaiting_approval" } });
  }

  if (intent.type === "learn_topic") {
    const result = await learnFromTopic(env, intent.topic, mode);
    return json({ ...result, task: { type: "learn_topic", status: result.saved ? "completed" : "awaiting_approval" } });
  }

  if (intent.type === "execute") {
    let lang = body.language || "js";
    let rawCode = body.code || intent.raw;

    const match = intent.raw.match(/^(js|javascript|py|python|java|c|cpp|c\+\+)\s+([\s\S]+)$/i);
    if (match) { lang = match[1]; rawCode = match[2]; }

    const cleanCode = stripCodeArtifacts(rawCode);
    if (!cleanCode) return json({ error: "Code is required." }, 400);

    const exec = await executeCodePiston(lang, cleanCode);
    return json({
      answer: `Execution Result (${exec.language}) [${exec.engine || "engine"}]:\nExit Code: ${exec.exitCode}\nSTDOUT:\n${exec.stdout || "(empty)"}\nSTDERR:\n${exec.stderr || "(empty)"}`,
      execution: exec,
      task: { type: "code_execution", status: "executed" }
    });
  }

  const fileText = String(body.fileText || body.text || "").slice(0, 18000);
  if (intent.type === "analyze" || (fileText && body.fileName)) {
    if (!fileText.trim()) throw new Error("Attach a readable text file and send /analyze.");
    const answer = await runAI(env, [
      { role: "system", content: buildSystemPrompt("(File analysis mode)") },
      { role: "user", content: `Task: ${message}\nFile: ${String(body.fileName || "provided text").slice(0, 180)}\n\nContent:\n${fileText}` }
    ], 1600, 0.2);
    return json({ answer, task: { type: "file_analysis", status: "completed" } });
  }

  const knowledge = await searchKnowledge(env, message, body.knowledge || []);
  const d1Knowledge = knowledge.filter(item => item.retrievalSource === "d1");
  const browserKnowledge = knowledge.filter(item => item.retrievalSource === "browser");

  const looksLikeResearch = /\b(research|compare|difference|vs|versus|kya\s+hai|explain|about|overview|information)\b/i.test(message);
  const strategyNote = looksLikeResearch ? await getResearchStrategy(env) : null;

  const context = knowledge.map(item =>
    `RETRIEVAL SOURCE: ${item.retrievalSource === "d1" ? "D1 PERSISTENT DATABASE" : "BROWSER LOCAL KNOWLEDGE"}\n` +
    `KNOWLEDGE ID: ${item.id || "ID unavailable"}\nTITLE: ${item.title}\nSOURCE: ${item.sourceUrl || "saved knowledge"}\n` +
    `SUMMARY:\n${item.summary || ""}\nFULL TEXT:\n${item.fullText || ""}`
  ).join("\n\n--------------------\n\n").slice(0, 9000);

  const history = normalizeHistory(body.history, message);
  const system = buildSystemPrompt(context, strategyNote);
  const isCodePrompt = /\b(java|python|javascript|code|function|class|solver|algorithm|math|derivative|hessian|proof)\b/i.test(message);
  const temp = isCodePrompt ? 0.1 : 0.25;

  let answer = await runAI(env, [
    { role: "system", content: system },
    ...history,
    { role: "user", content: message }
  ], 1800, temp);

  let executionResult = null;
  const wantsExecution = /\b(execute|run|chalao|run\s*karo|test\s*karo|compile|verify|run\s*it|chalado)\b/i.test(message);
  const hasExecuteMarker = /EXECUTE_NOW\b/i.test(answer);
  const codeBlocks = extractCodeBlocks(answer);
  const suggestions = [];

  if ((wantsExecution || hasExecuteMarker) && codeBlocks.length > 0) {
    const lastBlock = codeBlocks[codeBlocks.length - 1];
    const langMap = {
      "java": "java",
      "python": "python",
      "py": "python",
      "javascript": "js",
      "js": "js",
      "c": "c",
      "cpp": "cpp",
      "c++": "cpp"
    };
    const detectedLang = langMap[lastBlock.language.toLowerCase()] || null;

    if (detectedLang) {
      try {
        executionResult = await executeCodePiston(detectedLang, stripCodeArtifacts(lastBlock.code));
        const verifyPrompt = `You wrote this code:\n\`\`\`${lastBlock.language}\n${lastBlock.code}\n\`\`\`\n\nThe code was executed. ACTUAL output:\n\nExit Code: ${executionResult.exitCode}\nSTDOUT:\n${executionResult.stdout || "(empty)"}\nSTDERR:\n${executionResult.stderr || "(empty)"}\nEngine: ${executionResult.engine}\n\nProvide:\n1. Execution status (SUCCESS/FAILED)\n2. Exact output verification\n3. If failed, explain error + fixed code\n4. Confirmation of what was verified\n\nBe honest — use ONLY this actual output. Never fabricate.`;

        answer = await runAI(env, [
          { role: "system", content: system },
          ...history,
          { role: "user", content: message },
          { role: "assistant", content: answer },
          { role: "user", content: verifyPrompt }
        ], 1600, 0.2);
      } catch (execErr) {
        executionResult = {
          exitCode: -1,
          stdout: "",
          stderr: "Auto-execution failed: " + execErr.message,
          engine: "error"
        };
      }
    }
  }

  if (!executionResult && hasExecuteMarker && codeBlocks.length > 0) {
    const lastBlock = codeBlocks[codeBlocks.length - 1];
    suggestions.push({
      id: "run_code_btn",
      label: "▶️ Run Code",
      action: "execute",
      language: lastBlock.language || "java",
      code: stripCodeArtifacts(lastBlock.code)
    });
  }

  if (!executionResult && !hasExecuteMarker && codeBlocks.length > 0) {
    const lastBlock = codeBlocks[codeBlocks.length - 1];
    suggestions.push({
      id: "run_code_btn",
      label: "▶️ Run This Code",
      action: "execute",
      language: lastBlock.language || "java",
      code: stripCodeArtifacts(lastBlock.code)
    });
  }

  return json({
    answer,
    execution: executionResult,
    suggestions,
    task: { type: "assistant_task", status: "answered" },
    knowledgeUsed: knowledge.length,
    strategyInjected: !!strategyNote,
    knowledgeSources: knowledge.map(item => ({
      id: item.id || null, title: item.title || "Untitled",
      source: item.retrievalSource === "d1" ? "D1 persistent database" : "Browser localStorage"
    })),
    knowledgeRetrieval: { d1Matches: d1Knowledge.length, browserMatches: browserKnowledge.length, d1Connected: !!env.DB }
  });
}

/* ================================
   MAIN ROUTER
================================ */

async function route(req, env) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const origin = req.headers.get("Origin");

  if (origin && origin !== APP_ORIGIN) return json({ error: "Origin not allowed." }, 403);
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

  if (req.method === "GET" && path.endsWith("/health")) {
    return json({ status: "ok", app: "A+ GPT Agent Engine", version: VERSION, ai: !!env.AI, d1: !!env.DB });
  }

  if (path.endsWith("/auth/login")) return handleLogin(req, env);

  if (!(await verifySession(req, env))) {
    return json({ error: "Authentication required. Please log in again.", code: "AUTH_REQUIRED" }, 401);
  }

  if (req.method === "GET" && path.endsWith("/skills")) {
    return json({
      skills: [
        { id: "web-research", name: "Topic research", status: "available", scope: "Hindi and English Wikipedia + strategy-driven source declaration" },
        { id: "website-learning", name: "Website learning", status: "available", scope: "Direct fetch + r.jina.ai proxy fallback for Cloudflare-protected sites" },
        { id: "topic-learning", name: "Topic study notes", status: "available", scope: "Research and prepare notes" },
        { id: "text-file-analysis", name: "File analysis", status: "available", scope: "Text, Markdown, CSV, JSON, HTML, XML, JS, PY" },
        { id: "code-execution", name: "Real Code Execution", status: "available", scope: "JS, Python, Java, C, C++ via Piston/Wandbox/Judge0 + auto-execute + suggestions" },
        { id: "knowledge-retrieval", name: "Knowledge retrieval", status: env.DB ? "persistent" : "browser-only", scope: "Automatic D1 retrieval + verified saves" }
      ]
    });
  }

  if (req.method === "GET" && path.endsWith("/knowledge")) {
    if (!env.DB) return json({ persistent: false, entries: [] });
    const limit = Math.min(50, Math.max(1, Number(url.searchParams.get("limit") || 20)));
    const result = await env.DB.prepare(
      `SELECT id,title,content,source_url,keywords,created_at FROM knowledge WHERE user_id=? ORDER BY created_at DESC LIMIT ?`
    ).bind(OWNER_ID, limit).all();
    return json({ persistent: true, entries: (result.results || []).map(decodeKnowledgeRow) });
  }

  if (req.method !== "POST") return json({ error: "Method not allowed.", path }, 405);

  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }

  try {
    if (path.endsWith("/chat") || path.endsWith("/task")) return await handleTask(req, env, body);
    if (path.endsWith("/research")) return json(await research(env, body.query));
    if (path.endsWith("/execute")) {
      const lang = body.language || "js";
      const code = stripCodeArtifacts(body.code || "");
      if (!code) return json({ error: "Code is required." }, 400);
      const exec = await executeCodePiston(lang, code);
      return json({ execution: exec });
    }
    if (path.endsWith("/learn")) {
      let source;
      if (body.url) source = await readWebsite(String(body.url));
      else {
        const text = String(body.text || "").slice(0, 18000);
        if (!text.trim()) return json({ error: "Provide a URL or readable document text." }, 400);
        source = { title: String(body.title || "Uploaded document").slice(0, 180), url: String(body.sourceUrl || "uploaded-document"), text };
      }
      return json(await prepareLearning(env, source, body.mode));
    }
    if (path.endsWith("/knowledge/save")) {
      if (!body.entry?.id || !body.entry?.summary) return json({ error: "Knowledge entry is incomplete." }, 400);
      const entry = await saveEntry(env, body.entry);
      return json({ saved: entry.verified === true, verified: entry.verified === true, entry, persistent: !!env.DB });
    }
    if (path.endsWith("/knowledge/search")) {
      const entries = await searchKnowledge(env, body.query || "", []);
      return json({ persistent: !!env.DB, entries });
    }
    if (path.endsWith("/analyze")) {
      return await handleTask(req, env, { ...body, instruction: body.instruction || "Analyze the attached text file." });
    }
    return json({ error: "Unknown API route.", path }, 404);
  } catch (error) {
    const errorName = String(error?.name || "Error");
    const errorMessage = String(error?.message || "Unknown server error.").slice(0, 2000);
    const errorStack = String(error?.stack || "Stack trace unavailable.").slice(0, 5000);
    console.error("A+ GPT SERVER DIAGNOSTIC", { path, errorName, errorMessage, errorStack, timestamp: new Date().toISOString() });
    return json({ error: errorMessage, errorName }, 500);
  }
}

export default {
  async fetch(request, env) { return route(request, env); }
};
