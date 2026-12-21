const VERSION = "1.4.1";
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
   AUTHENTICATION (Preserved)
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
  if (secret.length < 32) {
    throw new Error("SESSION_SECRET is missing or too short.");
  }
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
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
  } catch {
    return false;
  }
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

async function handleLogin(request, env) {
  if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
  if (!env.APP_PASSWORD) return json({ error: "APP_PASSWORD secret is not configured." }, 503);
  if (!env.SESSION_SECRET || String(env.SESSION_SECRET).length < 32) {
    return json({ error: "SESSION_SECRET is missing or too short." }, 503);
  }
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
  const password = String(body.password || "");
  if (!(await passwordMatches(password, env.APP_PASSWORD))) {
    return json({ error: "Incorrect password." }, 401);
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

function safeUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error("Invalid URL."); }
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("Only HTTP and HTTPS URLs are allowed.");
  if (u.username || u.password) throw new Error("URLs containing credentials are not allowed.");
  const h = u.hostname.toLowerCase();
  if (
    h === "localhost" || h.endsWith(".localhost") || h === "127.0.0.1" ||
    h === "0.0.0.0" || h === "::1" || h.startsWith("10.") ||
    h.startsWith("192.168.") || /^172\.(1[6-9]|2\d|3[01])\./.test(h)
  ) {
    throw new Error("Private network URLs are blocked.");
  }
  return u;
}

/* ================================
   AUTO CODE POST-PROCESSOR
================================ */

function fixCodeMultiplication(text) {
  if (!text) return text;
  return text.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (match, lang, code) => {
    let fixed = code;
    fixed = fixed.replace(/(\b\d+(?:\.\d+)?)\s+Math\.pow/g, "$1 * Math.pow");
    fixed = fixed.replace(/(\b\d+(?:\.\d+)?)\s+(?=[a-zA-Z_][a-zA-Z0-9_]*\b)/g, (m, num, offset, str) => {
      const nextWord = str.slice(offset + m.length).match(/^[a-zA-Z_]\w*/)?.[0];
      const keywords = ["return","if","else","for","while","new","public","private","static","class","int","double","float","long","boolean","void","enum","String","System","Math","true","false","null"];
      if (keywords.includes(nextWord)) return m;
      return num + " * ";
    });
    const kw = "return|if|else|for|while|new|public|private|static|class|int|double|float|long|boolean|void|enum|String|System|Math|true|false|null|break|continue|switch|case|default|try|catch|finally|throw|throws|extends|implements|package|import";
    fixed = fixed.replace(new RegExp(`\\b([a-zA-Z_]\\w*)\\s+(?=[a-zA-Z_]\\w*\\b)(?!(?:${kw})\\b)`, "g"), "$1 * ");
    fixed = fixed.replace(/(\])\s+(?=[a-zA-Z_]\w*|\[)/g, "$1 * ");
    fixed = fixed.replace(/(\))\s+(?=[a-zA-Z0-9_(])/g, "$1 * ");
    return "```" + lang + "\n" + fixed + "```";
  });
}

/* ================================
   AI ENGINE (v1.4.1)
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
      chat_template_kwargs: {
        enable_thinking: false,
        clear_thinking: true
      }
    });
  } catch (error) {
    throw new Error("AI model request failed: " + error.message);
  }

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
    if (finishReason === "length") {
      throw new Error("AI output limit reached before visible answer.");
    }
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

  return fixCodeMultiplication(fullText);
}

/* ================================
   CODE EXECUTION — PISTON + WANDBOX FALLBACK (NEW!)
================================ */

async function executeCodePiston(language, code) {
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
        "User-Agent": "APlusGPT-Worker/1.4.1"
      },
      body: JSON.stringify({
        language: target.language,
        version: target.version,
        files: [{ content: String(code || "") }]
      })
    });

    if (resp.status === 401 || resp.status === 403) {
      // Piston requires auth now — fallback to Wandbox
      return await executeCodeWandbox(language, code);
    }

    if (!resp.ok) {
      // Fallback for other Piston errors
      return await executeCodeWandbox(language, code);
    }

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
      // Empty unexpected result — try Wandbox
      return await executeCodeWandbox(language, code);
    }
    return out;
  } catch (err) {
    // Network/Piston down — fallback
    return await executeCodeWandbox(language, code);
  }
}

async function executeCodeWandbox(language, code) {
  const compilerMap = {
    "java": "openjdk-jdk-15.0.2+5",
    "python": "cpython-3.10.0",
    "py": "cpython-3.10.0",
    "javascript": "nodejs-18.15.0",
    "js": "nodejs-18.15.0",
    "c": "gcc-head-c",
    "cpp": "gcc-head",
    "c++": "gcc-head"
  };

  const compiler = compilerMap[String(language || "").toLowerCase()] || "cpython-3.10.0";

  try {
    const resp = await fetch("https://wandbox.org/api/compile.json", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "APlusGPT-Worker/1.4.1"
      },
      body: JSON.stringify({
        compiler: compiler,
        code: String(code || ""),
        "compiler-option-raw": "",
        "runtime-option-raw": ""
      })
    });

    if (!resp.ok) {
      const errText = await resp.text();
      return {
        stdout: "",
        stderr: `Wandbox API error (HTTP ${resp.status}). ${errText.slice(0, 300)}`,
        exitCode: -1,
        language: language,
        version: compiler,
        engine: "wandbox"
      };
    }

    const data = await resp.json();
    const statusNum = Number(data.status || 0);
    return {
      stdout: data.program_output || "",
      stderr: data.program_error || data.compiler_error || data.compiler_message || "",
      exitCode: statusNum,
      language: language,
      version: compiler,
      engine: "wandbox"
    };
  } catch (err) {
    return {
      stdout: "",
      stderr: `Both Piston and Wandbox execution services failed. ${err.message}`,
      exitCode: -1,
      language: language,
      version: compiler,
      engine: "failed"
    };
  }
}

/* ================================
   WEBSITE READING & WIKIPEDIA
================================ */

async function readWebsite(raw) {
  const url = safeUrl(raw);
  const response = await fetch(url.toString(), {
    headers: {
      "user-agent": "APlusGPT-Agent/1.4.1",
      "accept": "text/html,text/plain,application/xhtml+xml"
    },
    redirect: "follow",
    signal: AbortSignal.timeout(15000)
  });
  if (!response.ok) throw new Error(`Website returned HTTP ${response.status}.`);
  const type = response.headers.get("content-type") || "";
  if (!/text\/html|text\/plain|application\/xhtml\+xml/i.test(type)) {
    throw new Error("This URL does not return readable HTML or text.");
  }
  const rawText = (await response.text()).slice(0, 1000000);
  const title = (rawText.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || url.hostname;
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
    headers: { "user-agent": "APlusGPT-Agent/1.4.1", "accept": "application/json" },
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
  const data = await wikiApi(language, {
    action: "query", prop: "extracts", explaintext: 1, exchars: 7000, pageids: pageIds.join("|")
  });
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
  return [
    { lang: "en", q: query },
    { lang: "en", q: `${query} overview` }
  ];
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
        if (!seen.has(key)) {
          seen.add(key);
          collected.push({ lang: item.lang, pageid: hit.pageid, title: hit.title });
        }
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

  if (!sources.length) {
    throw new Error("Research sources could not be retrieved. " + errors.slice(0, 2).join("; "));
  }

  const material = sources.map(s => `SOURCE: ${s.title}\nURL: ${s.url}\n${s.text}`).join("\n\n---\n\n").slice(0, 26000);

  const answer = await runAI(env, [
    {
      role: "system",
      content: "You are A+ GPT Research Assistant. Use supplied source material for factual claims. Organize information clearly with examples. Mention source titles. Never claim exhaustive internet research. This research engine searches Wikipedia only."
    },
    { role: "user", content: `Research request: ${q}\n\nSource material:\n${material}` }
  ], 1800, 0.3);

  return {
    answer,
    sources: sources.map(s => ({ title: s.title, url: s.url, language: s.language })),
    researchProvider: "Hindi and English Wikipedia",
    limitation: "This version currently searches Wikipedia, not the entire web."
  };
}

/* ================================
   CHAT HISTORY HELPERS
================================ */

function normalizeHistory(history, currentMessage) {
  const safe = (Array.isArray(history) ? history : [])
    .filter(message => message && (message.role === "user" || message.role === "assistant"))
    .slice(-12)
    .map(message => ({ role: message.role, content: String(message.content || "").slice(0, 3500) }));

  if (safe.length && safe[safe.length - 1].role === "user" && safe[safe.length - 1].content === currentMessage) {
    safe.pop();
  }
  return safe;
}

/* ================================
   D1 KNOWLEDGE STORAGE
================================ */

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

async function saveEntry(env, entry) {
  if (!entry?.id) throw new Error("Knowledge entry ID is missing.");
  if (!env.DB) return { ...entry, verified: false, reason: "D1 not bound" };

  const storedContent = JSON.stringify({
    summary: String(entry.summary || ""),
    fullText: String(entry.fullText || "")
  });
  const keywords = JSON.stringify(Array.isArray(entry.keywords) ? entry.keywords : []);

  await env.DB.prepare(
    `INSERT INTO knowledge (id,user_id,title,content,source_url,keywords,created_at) VALUES (?,?,?,?,?,?,?)
     ON CONFLICT(id) DO UPDATE SET title=excluded.title, content=excluded.content, source_url=excluded.source_url, keywords=excluded.keywords, created_at=excluded.created_at
     WHERE knowledge.user_id=excluded.user_id`
  ).bind(
    String(entry.id), OWNER_ID, String(entry.title || "Untitled"),
    storedContent, String(entry.sourceUrl || ""), keywords,
    entry.createdAt ? new Date(entry.createdAt).toISOString() : new Date().toISOString()
  ).run();

  const verify = await env.DB.prepare(
    `SELECT id, title FROM knowledge WHERE id=? AND user_id=?`
  ).bind(String(entry.id), OWNER_ID).first();

  if (!verify) throw new Error("D1 save verification failed: Record not found after insert.");
  return { ...entry, verified: true };
}

/* ================================
   LEARNING ENGINE
================================ */

async function prepareLearning(env, source, mode) {
  if (!source.text?.trim()) throw new Error("There is no readable source content to learn.");

  const summary = await runAI(env, [
    {
      role: "system",
      content: "Create a faithful reusable knowledge note. Include important facts, definitions, procedures and uncertainty. Do not invent facts. Use clear headings."
    },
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
      saved: saved.verified,
      persistent: !!env.DB,
      entry,
      answer: saved.verified
        ? `I studied the source, saved it in D1, and verified the record: ${entry.title}`
        : `I prepared the note, but D1 persistence is unavailable.`,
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
   INTENT DETECTION
================================ */

function detectIntent(message) {
  const q = String(message || "").trim();

  if (/^\/research(?:\s+|$)/i.test(q)) {
    return { type: "research", query: q.replace(/^\/research\s*/i, "").trim() };
  }
  if (/^\/learn(?:\s+|$)/i.test(q)) {
    const content = q.replace(/^\/learn\s*/i, "").trim();
    if (!content) return { type: "chat" };
    const url = content.match(/https?:\/\/[^\s]+/i)?.[0]?.replace(/[),.;]+$/, "");
    if (url) return { type: "learn_url", url };
    return { type: "learn_topic", topic: content.slice(0, 300) };
  }
  if (/^\/analyze(?:\s+|$)/i.test(q) || /^\/analyse(?:\s+|$)/i.test(q)) {
    return { type: "analyze" };
  }
  if (/^\/execute(?:\s+|$)/i.test(q)) {
    return { type: "execute", raw: q.replace(/^\/execute\s*/i, "").trim() };
  }
  return { type: "chat" };
}

/* ================================
   UNIVERSAL SYSTEM PROMPT (5 Laws + Pipeline)
================================ */

function buildSystemPrompt(context) {
  return `
You are A+ GPT (v1.4.1), a high-reliability, universal problem-solving AI assistant.

==================================================
5 UNIVERSAL LAWS (APPLY TO EVERY TASK: MATH, CODE, RESEARCH, LOGIC)
==================================================

LAW 1 — UNIVERSAL VERIFICATION (NO ASSUMPTION):
Never assume your output is correct or complete without verification.
Double-check every calculation, loop, boundary, and step.
If you cannot run code or verify externally, explicitly state [UNVERIFIED] or "Analytical Estimate — Not Executed".

LAW 2 — ZERO-TRUNCATION & COMPLETE DELIVERABLE:
A partial answer is a FAILURE.
If a response is long, split it cleanly into "Part 1/N", "Part 2/N", etc., and complete every part.
Never use "..." to skip required code or steps. Never cut off brackets or functions.

LAW 3 — STRICT INPUT & EDGE-CASE SANITIZATION:
Before solving, check invalid inputs, zero/negative values, division by zero, overflow, NaN/Infinity, and empty cases.
Explicitly handle every edge case.

LAW 4 — EXPLICIT REPRESENTATION (NO IMPLICIT AMBIGUITY):
In Java/JS/C++/Python code, EVERY multiplication MUST have an explicit "*".
Never write "2x", "4xy", "12xx", or "H[0][0]H[1][1]". Always write "2 * x", "4 * x * y", "12 * x * x", "H[0][0] * H[1][1]".
Make every logical/mathematical step explicit and justified.

LAW 5 — GROUNDED HONESTY & SOURCE TRUTH:
Never fake success, fake execution, fake precision, or fake sources.
Distinguish clearly between:
- D1 persistent knowledge (only if present in the supplied context, with exact ID)
- Browser local knowledge
- Your own general model knowledge
If D1 save or search wasn't verified, state "Not verified / Not saved".

==================================================
MANDATORY 4-STEP PIPELINE
==================================================
1. PLAN: Break the task into sub-tasks and list all requirements.
2. SOLVE: Work step-by-step (derivations, explicit code, structured research).
3. SELF-AUDIT: Before sending, check:
   - Are all sub-tasks done?
   - Is every "*" present in code?
   - Are all edge cases handled?
   - Is anything truncated?
   - Did you claim execution/save without evidence?
4. DELIVER: Output the complete final result. If impossible or incomplete, declare "INCOMPLETE — Reason: ...".

==================================================
CAPABILITIES & COMMANDS
==================================================
1. Normal Chat / Coding / Math: Reply directly in user's language.
2. /research <topic>: Wikipedia research with sources.
3. /learn <url or topic>: Read website/Wikipedia and prepare knowledge note.
4. /analyze: Analyze attached text files.
5. /execute <language> <code>: Run code via Piston/Wandbox and return real stdout/stderr/exitCode.
6. D1 Knowledge: Automatically searched. Reference with "D1 से मिली जानकारी" and exact ID when used.

STRICT RESTRICTIONS:
- Do not reveal chain-of-thought or internal reasoning.
- Do not claim desktop control or binary AC7 editing.
- Do not start /research or /learn automatically unless commanded.

==================================================
RETRIEVED KNOWLEDGE CONTEXT
==================================================
${context || "(No matching saved knowledge was found.)"}
`;
}

/* ================================
   TASK HANDLER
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
    let code = body.code || intent.raw;
    const match = intent.raw.match(/^(js|javascript|py|python|java|c|cpp|c\+\+)\s+([\s\S]+)$/i);
    if (match) {
      lang = match[1];
      code = match[2];
    }
    const exec = await executeCodePiston(lang, code);
    return json({
      answer: `Execution Result (${exec.language}) [${exec.engine || 'engine'}]:\nExit Code: ${exec.exitCode}\nSTDOUT:\n${exec.stdout || "(empty)"}\nSTDERR:\n${exec.stderr || "(empty)"}`,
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

  const context = knowledge.map(item =>
    `RETRIEVAL SOURCE: ${item.retrievalSource === "d1" ? "D1 PERSISTENT DATABASE" : "BROWSER LOCAL KNOWLEDGE"}\n` +
    `KNOWLEDGE ID: ${item.id || "ID unavailable"}\n` +
    `TITLE: ${item.title}\n` +
    `SOURCE: ${item.sourceUrl || "saved knowledge"}\n` +
    `SUMMARY:\n${item.summary || ""}\n` +
    `FULL TEXT:\n${item.fullText || ""}`
  ).join("\n\n--------------------\n\n").slice(0, 9000);

  const history = normalizeHistory(body.history, message);
  const system = buildSystemPrompt(context);

  const isCodePrompt = /\b(java|python|javascript|code|function|class|solver|algorithm|math|derivative|hessian|proof)\b/i.test(message);
  const temp = isCodePrompt ? 0.15 : 0.25;

  const answer = await runAI(env, [
    { role: "system", content: system },
    ...history,
    { role: "user", content: message }
  ], 1800, temp);

  return json({
    answer,
    task: { type: "assistant_task", status: "answered" },
    knowledgeUsed: knowledge.length,
    knowledgeSources: knowledge.map(item => ({
      id: item.id || null,
      title: item.title || "Untitled",
      source: item.retrievalSource === "d1" ? "D1 persistent database" : "Browser localStorage"
    })),
    knowledgeRetrieval: {
      d1Matches: d1Knowledge.length,
      browserMatches: browserKnowledge.length,
      d1Connected: !!env.DB
    }
  });
}

/* ================================
   MAIN ROUTER
================================ */

async function route(req, env) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const origin = req.headers.get("Origin");

  if (origin && origin !== APP_ORIGIN) {
    return json({ error: "Origin not allowed." }, 403);
  }

  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS });
  }

  if (req.method === "GET" && path.endsWith("/health")) {
    return json({
      status: "ok",
      app: "A+ GPT Agent Engine",
      version: VERSION,
      ai: !!env.AI,
      d1: !!env.DB
    });
  }

  if (path.endsWith("/auth/login")) {
    return handleLogin(req, env);
  }

  if (!(await verifySession(req, env))) {
    return json({ error: "Authentication required. Please log in again.", code: "AUTH_REQUIRED" }, 401);
  }

  if (req.method === "GET" && path.endsWith("/skills")) {
    return json({
      skills: [
        { id: "web-research", name: "Topic research", status: "available", scope: "Hindi and English Wikipedia" },
        { id: "website-learning", name: "Website learning", status: "available", scope: "Readable public HTML/text URLs" },
        { id: "topic-learning", name: "Topic study notes", status: "available", scope: "Research and prepare notes" },
        { id: "text-file-analysis", name: "Text file analysis", status: "available", scope: "Text, Markdown, CSV, JSON, HTML, XML, JS, PY" },
        { id: "code-execution", name: "Real Code Execution", status: "available", scope: "JS, Python, Java, C, C++ via Piston/Wandbox fallback" },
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
    if (path.endsWith("/chat") || path.endsWith("/task")) {
      return await handleTask(req, env, body);
    }

    if (path.endsWith("/research")) {
      return json(await research(env, body.query));
    }

    if (path.endsWith("/execute")) {
      const lang = body.language || "js";
      const code = body.code || "";
      if (!code.trim()) return json({ error: "Code is required." }, 400);
      const exec = await executeCodePiston(lang, code);
      return json({ execution: exec });
    }

    if (path.endsWith("/learn")) {
      let source;
      if (body.url) {
        source = await readWebsite(String(body.url));
      } else {
        const text = String(body.text || "").slice(0, 18000);
        if (!text.trim()) return json({ error: "Provide a URL or readable document text." }, 400);
        source = {
          title: String(body.title || "Uploaded document").slice(0, 180),
          url: String(body.sourceUrl || "uploaded-document"),
          text
        };
      }
      return json(await prepareLearning(env, source, body.mode));
    }

    if (path.endsWith("/knowledge/save")) {
      if (!body.entry?.id || !body.entry?.summary) {
        return json({ error: "Knowledge entry is incomplete." }, 400);
      }
      const entry = await saveEntry(env, body.entry);
      return json({ saved: entry.verified === true, verified: entry.verified === true, entry, persistent: !!env.DB });
    }

    if (path.endsWith("/knowledge/search")) {
      const entries = await searchKnowledge(env, body.query || "", []);
      return json({ persistent: !!env.DB, entries });
    }

    if (path.endsWith("/analyze")) {
      return await handleTask(req, env, {
        ...body,
        instruction: body.instruction || "Analyze the attached text file."
      });
    }

    return json({ error: "Unknown API route.", path }, 404);

  } catch (error) {
    const errorName = String(error?.name || "Error");
    const errorMessage = String(error?.message || "Unknown server error.").slice(0, 2000);
    const errorStack = String(error?.stack || "Stack trace unavailable.").slice(0, 5000);

    console.error("A+ GPT SERVER DIAGNOSTIC", {
      path, errorName, errorMessage, errorStack, timestamp: new Date().toISOString()
    });

    return json({ error: errorMessage, errorName }, 500);
  }
}

export default {
  async fetch(request, env) {
    return route(request, env);
  }
};
