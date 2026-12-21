
/**
 * A+ GPT AGENT ENGINE v1.3.3
 * Cloudflare Workers AI + D1
 *
 * Required bindings:
 * AI = Workers AI
 * DB = D1 database (aplus-gpt-memory)
 *
 * Required secrets:
 * APP_PASSWORD
 * SESSION_SECRET
 */

const VERSION = "1.3.3";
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

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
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

  const payload = {
    v: 1,
    iat: now,
    exp: now + SESSION_LIFETIME_SECONDS
  };

  const encoded = base64UrlEncode(
    encoder.encode(JSON.stringify(payload))
  );

  const key = await getSessionKey(env);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(encoded)
  );

  return {
    token: encoded + "." +
      base64UrlEncode(new Uint8Array(signature)),
    expiresIn: SESSION_LIFETIME_SECONDS
  };
}

async function verifySession(request, env) {
  try {
    const authorization =
      request.headers.get("authorization") || "";

    const match = authorization.match(
      /^Bearer\s+([A-Za-z0-9._-]+)$/i
    );

    if (!match) return false;

    const parts = match[1].split(".");
    if (parts.length !== 2) return false;

    const key = await getSessionKey(env);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      base64UrlDecode(parts[1]),
      encoder.encode(parts[0])
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(
        base64UrlDecode(parts[0])
      )
    );

    const now = Math.floor(Date.now() / 1000);

    return payload?.v === 1 &&
      Number.isFinite(payload.exp) &&
      payload.exp > now &&
      Number.isFinite(payload.iat) &&
      payload.iat <= now + 60;

  } catch {
    return false;
  }
}

async function passwordMatches(provided, expected) {
  if (!provided || !expected) return false;

  const [a, b] = await Promise.all([
    crypto.subtle.digest(
      "SHA-256",
      encoder.encode(String(provided))
    ),
    crypto.subtle.digest(
      "SHA-256",
      encoder.encode(String(expected))
    )
  ]);

  const left = new Uint8Array(a);
  const right = new Uint8Array(b);

  let difference = 0;

  for (let i = 0; i < left.length; i++) {
    difference |= left[i] ^ right[i];
  }

  return difference === 0;
}

async function handleLogin(request, env) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed." }, 405);
  }

  if (!env.APP_PASSWORD) {
    return json({
      error: "APP_PASSWORD secret is not configured."
    }, 503);
  }

  if (
    !env.SESSION_SECRET ||
    String(env.SESSION_SECRET).length < 32
  ) {
    return json({
      error: "SESSION_SECRET is missing or too short."
    }, 503);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: "Invalid JSON body." }, 400);
  }

  const password = String(body.password || "");

  if (!(await passwordMatches(password, env.APP_PASSWORD))) {
    return json({ error: "Incorrect password." }, 401);
  }

  const session = await createSession(env);

  return json({
    success: true,
    token: session.token,
    expiresIn: session.expiresIn
  });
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

  try {
    u = new URL(raw);
  } catch {
    throw new Error("Invalid URL.");
  }

  if (!["http:", "https:"].includes(u.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are allowed.");
  }

  if (u.username || u.password) {
    throw new Error("URLs containing credentials are not allowed.");
  }

  const h = u.hostname.toLowerCase();

  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "127.0.0.1" ||
    h === "0.0.0.0" ||
    h === "::1" ||
    h.startsWith("10.") ||
    h.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h)
  ) {
    throw new Error("Private network URLs are blocked.");
  }

  return u;
}

/* ================================
   AI ENGINE
================================ */


async function runAI(env, messages, maxTokens = 1200) {
  if (!env.AI) {
    throw new Error("Cloudflare AI binding is missing.");
  }

  const model = env.AI_MODEL || MODEL;

  let result;

  try {
    result = await env.AI.run(model, {
      messages,
      max_tokens: maxTokens,
      temperature: 0.25
    });
  } catch (error) {
    throw new Error("AI model request failed: " + error.message);
  }

  const candidates = [
    result?.choices?.[0]?.message?.content,
    result?.result?.choices?.[0]?.message?.content,
    result?.response,
    result?.result?.response,
    typeof result?.result === "string"
      ? result.result
      : undefined,
    result?.content
  ];

  const answer = candidates.find(
    value =>
      typeof value === "string" &&
      value.trim().length > 0
  );

  if (!answer) {
    // Safe diagnostic: response structure only.
    // Never log prompts, passwords, tokens or generated text.
    const describeValue = value => {
      if (value === null) return "null";

      if (Array.isArray(value)) {
        return {
          type: "array",
          length: value.length
        };
      }

      if (typeof value === "string") {
        return {
          type: "string",
          length: value.length
        };
      }

      if (typeof value !== "object") {
        return typeof value;
      }

      return {
        type: "object",
        keys: Object.keys(value).slice(0, 30)
      };
    };

    const responseDiagnostic = {
      model,
      topLevel: describeValue(result),
      resultField: describeValue(result?.result),
      responseField: describeValue(result?.response),
      contentField: describeValue(result?.content),
      choicesField: describeValue(result?.choices),
      firstChoice: describeValue(result?.choices?.[0]),
      firstMessage: describeValue(result?.choices?.[0]?.message),
      firstMessageContent: describeValue(
        result?.choices?.[0]?.message?.content
      ),
      nestedChoices: describeValue(result?.result?.choices),
      nestedFirstMessage: describeValue(
        result?.result?.choices?.[0]?.message
      ),
      nestedMessageContent: describeValue(
        result?.result?.choices?.[0]?.message?.content
      )
    };

    console.error(
      "A+ GPT AI RESPONSE SHAPE",
      responseDiagnostic
    );

    throw new Error(
      "AI returned an empty response. Response structure diagnostic was logged."
    );
  }

  return answer.trim();
}


/* ================================
   WEBSITE READING
================================ */

async function readWebsite(raw) {
  const url = safeUrl(raw);

  const response = await fetch(url.toString(), {
    headers: {
      "user-agent": "APlusGPT-Agent/1.3.2",
      "accept": "text/html,text/plain,application/xhtml+xml"
    },
    redirect: "follow",
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error(
      `Website returned HTTP ${response.status}.`
    );
  }

  const type = response.headers.get("content-type") || "";

  if (!/text\/html|text\/plain|application\/xhtml\+xml/i.test(type)) {
    throw new Error("This URL does not return readable HTML or text.");
  }

  const rawText = (await response.text()).slice(0, 1000000);

  const title =
    (rawText.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]
    || url.hostname;

  return {
    title: clean(title).slice(0, 180),
    url: url.toString(),
    text: clean(rawText).slice(0, 18000)
  };
}

/* ================================
   WIKIPEDIA RESEARCH
================================ */

async function wikiApi(language, params) {
  const url = new URL(
    `https://${language}.wikipedia.org/w/api.php`
  );

  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, String(value));
  }

  url.searchParams.set("format", "json");
  url.searchParams.set("formatversion", "2");

  const response = await fetch(url.toString(), {
    headers: {
      "user-agent": "APlusGPT-Agent/1.3.2",
      "accept": "application/json"
    },
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error(
      `Wikipedia ${language} returned HTTP ${response.status}.`
    );
  }

  return response.json();
}

async function wikiSearch(language, query) {
  const data = await wikiApi(language, {
    action: "query",
    list: "search",
    srsearch: query,
    srlimit: 5,
    srprop: "snippet"
  });

  return data.query?.search || [];
}

async function wikiExtract(language, pageIds) {
  if (!pageIds.length) return [];

  const data = await wikiApi(language, {
    action: "query",
    prop: "extracts",
    explaintext: 1,
    exchars: 7000,
    pageids: pageIds.join("|")
  });

  return data.query?.pages || [];
}

function researchQueries(query) {
  if (/(hindi|हिन्दी|हिंदी)/i.test(query)) {
    return [
      { lang: "hi", q: "हिन्दी व्याकरण" },
      { lang: "hi", q: "हिन्दी भाषा" },
      { lang: "hi", q: "हिन्दी शब्दावली" },
      { lang: "en", q: "Hindi grammar" },
      { lang: "en", q: "Hindi language" },
      { lang: "en", q: "Hindi vocabulary and syntax" }
    ];
  }

  return [
    { lang: "en", q: query },
    { lang: "en", q: `${query} overview` }
  ];
}

async function research(env, query) {
  const q = String(query || "").trim().slice(0, 500);

  if (!q) {
    throw new Error("Research query is required.");
  }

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
          collected.push({
            lang: item.lang,
            pageid: hit.pageid,
            title: hit.title
          });
        }
      }
    } catch (error) {
      errors.push(error.message);
    }
  }

  const sources = [];

  for (const lang of ["hi", "en"]) {
    const group = collected
      .filter(item => item.lang === lang)
      .slice(0, 5);

    if (!group.length) continue;

    try {
      const pages = await wikiExtract(
        lang,
        group.map(item => item.pageid)
      );

      for (const page of pages) {
        const extract = String(page.extract || "").trim();

        if (extract.length < 100) continue;

        const title = page.title || "Wikipedia article";

        sources.push({
          title,
          language: lang === "hi"
            ? "Hindi Wikipedia"
            : "English Wikipedia",
          url:
            `https://${lang}.wikipedia.org/wiki/` +
            encodeURIComponent(title.replace(/ /g, "_")),
          text: extract.slice(0, 7000)
        });
      }
    } catch (error) {
      errors.push(error.message);
    }
  }

  if (!sources.length) {
    throw new Error(
      "Research sources could not be retrieved. " +
      errors.slice(0, 2).join("; ")
    );
  }

  const material = sources.map(source =>
    `SOURCE: ${source.title}\n` +
    `URL: ${source.url}\n` +
    source.text
  ).join("\n\n---\n\n").slice(0, 26000);

  const answer = await runAI(env, [
    {
      role: "system",
      content:
        "You are A+ GPT Research Assistant. " +
        "Use supplied source material for factual claims. " +
        "Organize information clearly with examples. " +
        "Mention source titles. " +
        "Never claim exhaustive internet research. " +
        "This research engine currently searches Wikipedia only."
    },
    {
      role: "user",
      content:
        `Research request: ${q}\n\n` +
        `Source material:\n${material}`
    }
  ], 1800);

  return {
    answer,
    sources: sources.map(source => ({
      title: source.title,
      url: source.url,
      language: source.language
    })),
    researchProvider: "Hindi and English Wikipedia",
    limitation: "This version currently searches Wikipedia, not the entire web."
  };
}

/* ================================
   CHAT HISTORY HELPERS
================================ */

function normalizeHistory(history, currentMessage) {
  const safe = (Array.isArray(history) ? history : [])
    .filter(message =>
      message &&
      (message.role === "user" || message.role === "assistant")
    )
    .slice(-12)
    .map(message => ({
      role: message.role,
      content: String(message.content || "").slice(0, 3500)
    }));

  if (
    safe.length &&
    safe[safe.length - 1].role === "user" &&
    safe[safe.length - 1].content === currentMessage
  ) {
    safe.pop();
  }

  return safe;
}

/* ================================
   D1 KNOWLEDGE STORAGE
   Existing schema preserved.
================================ */

function decodeKnowledgeRow(row) {
  let stored = {};

  try {
    stored = JSON.parse(String(row.content || ""));
  } catch {
    stored = {
      summary: String(row.content || ""),
      fullText: ""
    };
  }

  if (!stored || typeof stored !== "object") {
    stored = {
      summary: String(row.content || ""),
      fullText: ""
    };
  }

  let keywords = [];

  try {
    keywords = JSON.parse(String(row.keywords || "[]"));
  } catch {
    keywords = String(row.keywords || "")
      .split(",")
      .map(x => x.trim())
      .filter(Boolean);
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

/* ================================
   IMPROVED D1 KNOWLEDGE SEARCH
================================ */

async function searchKnowledge(env, query, clientKnowledge = []) {
  const local = Array.isArray(clientKnowledge)
    ? clientKnowledge.slice(0, 5).map(item => ({
        ...item,
        retrievalSource: "browser"
      }))
    : [];

  if (!env.DB) return local;

  const stopWords = new Set([
    "the", "is", "are", "was", "were", "a", "an",
    "and", "or", "to", "of", "in", "on", "for",
    "with", "about", "from", "my", "me", "you",
    "your", "this", "that", "it", "do", "does",
    "can", "could", "please", "explain", "tell",
    "show", "find", "search", "retrieve", "get",
    "database", "permanent", "knowledge", "saved",
    "note", "notes", "lesson", "lessons",
    "kya", "hai", "hain", "ka", "ki", "ke",
    "ko", "mein", "se", "aur", "mujhe", "mera",
    "meri", "batao", "samjhao", "karo"
  ]);

  const normalized = String(query || "")
    .toLowerCase()
    .replace(/temporal\s+dead\s+zone/g, "temporal dead zone tdz")
    .replace(/[^a-z0-9\u0900-\u097f]+/gi, " ")
    .trim();

  const terms = [...new Set(
    normalized.split(/\s+/)
      .filter(term =>
        term.length > 1 && !stopWords.has(term)
      )
  )].slice(0, 10);

  if (!terms.length) return local;

  const clauses = terms.map(() =>
    "(LOWER(title) LIKE ? OR LOWER(content) LIKE ? OR LOWER(keywords) LIKE ?)"
  ).join(" OR ");

  const binds = terms.flatMap(term => [
    `%${term}%`,
    `%${term}%`,
    `%${term}%`
  ]);

  const result = await env.DB.prepare(
    `SELECT id,title,content,source_url,keywords,created_at
     FROM knowledge
     WHERE user_id=? AND (${clauses})
     ORDER BY created_at DESC
     LIMIT 10`
  ).bind(OWNER_ID, ...binds).all();

  const saved = (result.results || []).map(row => ({
    ...decodeKnowledgeRow(row),
    retrievalSource: "d1"
  }));

  return [...saved, ...local].slice(0, 10);
}

async function saveEntry(env, entry) {
  if (!entry?.id) {
    throw new Error("Knowledge entry ID is missing.");
  }

  if (!env.DB) {
    return entry;
  }

  const storedContent = JSON.stringify({
    summary: String(entry.summary || ""),
    fullText: String(entry.fullText || "")
  });

  const keywords = JSON.stringify(
    Array.isArray(entry.keywords) ? entry.keywords : []
  );

  await env.DB.prepare(
    `INSERT INTO knowledge
     (id,user_id,title,content,source_url,keywords,created_at)
     VALUES (?,?,?,?,?,?,?)
     ON CONFLICT(id) DO UPDATE SET
       title=excluded.title,
       content=excluded.content,
       source_url=excluded.source_url,
       keywords=excluded.keywords,
       created_at=excluded.created_at
     WHERE knowledge.user_id=excluded.user_id`
  ).bind(
    String(entry.id),
    OWNER_ID,
    String(entry.title || "Untitled"),
    storedContent,
    String(entry.sourceUrl || ""),
    keywords,
    entry.createdAt
      ? new Date(entry.createdAt).toISOString()
      : new Date().toISOString()
  ).run();

  return entry;
}

/* ================================
   LEARNING ENGINE
================================ */

async function prepareLearning(env, source, mode) {
  if (!source.text?.trim()) {
    throw new Error("There is no readable source content to learn.");
  }

  const summary = await runAI(env, [
    {
      role: "system",
      content:
        "Create a faithful reusable knowledge note. " +
        "Include important facts, definitions, procedures and uncertainty. " +
        "Do not invent facts. Use clear headings."
    },
    {
      role: "user",
      content:
        `Title: ${source.title}\n` +
        `Source: ${source.url}\n` +
        `Content:\n${source.text.slice(0, 15000)}`
    }
  ], 1400);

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
    await saveEntry(env, entry);

    return {
      saved: true,
      persistent: !!env.DB,
      entry,
      answer:
        `I studied the source and prepared a knowledge note: ${entry.title}`,
      sources: [
        { title: source.title, url: source.url }
      ]
    };
  }

  return {
    pendingApproval: true,
    entry,
    summary,
    message:
      `I prepared a knowledge note from "${entry.title}". ` +
      "Review it and approve saving.",
    sources: [
      { title: source.title, url: source.url }
    ]
  };
}

async function learnFromTopic(env, topic, mode) {
  const result = await research(env, topic);

  const source = {
    title: `Study notes: ${topic}`,
    url: result.sources[0]?.url || "wikipedia-research",
    text:
      `Research topic: ${topic}\n\n` +
      `${result.answer}\n\nSources:\n` +
      result.sources.map(source =>
        `${source.title}: ${source.url}`
      ).join("\n")
  };

  const learned = await prepareLearning(env, source, mode);

  return {
    ...learned,
    answer: learned.saved
      ? `I researched "${topic}" and saved a searchable knowledge note. ` +
        "This does not change my underlying model weights.\n\n" +
        result.answer
      : `I researched "${topic}" and prepared study notes for your approval.\n\n` +
        result.answer,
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
    return {
      type: "research",
      query: q.replace(/^\/research\s*/i, "").trim()
    };
  }

  if (/^\/learn(?:\s+|$)/i.test(q)) {
    const content = q.replace(/^\/learn\s*/i, "").trim();

    if (!content) {
      return {
        type: "chat"
      };
    }

    const url = content.match(/https?:\/\/[^\s]+/i)?.[0]
      ?.replace(/[),.;]+$/, "");

    if (url) {
      return {
        type: "learn_url",
        url
      };
    }

    return {
      type: "learn_topic",
      topic: content.slice(0, 300)
    };
  }

  if (/^\/analyze(?:\s+|$)/i.test(q) ||
      /^\/analyse(?:\s+|$)/i.test(q)) {
    return {
      type: "analyze"
    };
  }

  return {
    type: "chat"
  };
}

/* ================================
   TASK HANDLER
================================ */

async function handleTask(req, env, body) {
  const message = String(
    body.instruction || body.message || ""
  ).trim().slice(0, 12000);

  if (!message) {
    return json({ error: "Write an instruction first." }, 400);
  }

  const mode = body.mode === "auto"
    ? "auto"
    : "approval";

  const intent = detectIntent(message);

  if (intent.type === "research") {
    const result = await research(env, intent.query);

    return json({
      ...result,
      task: {
        type: "research",
        status: "completed"
      }
    });
  }

  if (intent.type === "learn_url") {
    const source = await readWebsite(intent.url);
    const result = await prepareLearning(env, source, mode);

    return json({
      ...result,
      task: {
        type: "learn_website",
        status: result.saved
          ? "completed"
          : "awaiting_approval"
      }
    });
  }

  if (intent.type === "learn_topic") {
    const result = await learnFromTopic(
      env,
      intent.topic,
      mode
    );

    return json({
      ...result,
      task: {
        type: "learn_topic",
        status: result.saved
          ? "completed"
          : "awaiting_approval"
      }
    });
  }

  const fileText = String(
    body.fileText || body.text || ""
  ).slice(0, 18000);

  if (intent.type === "analyze" || (fileText && body.fileName)) {
    if (!fileText.trim()) {
      throw new Error(
        "Attach a readable text file and send /analyze."
      );
    }

    const answer = await runAI(env, [
      {
        role: "system",
        content:
          "Analyze the supplied text file carefully. " +
          "Explain its format and structure, identify anomalies " +
          "and propose safe next steps. " +
          "Never claim to have modified a file unless a real file-writing tool did so."
      },
      {
        role: "user",
        content:
          `Task: ${message}\n` +
          `File: ${String(body.fileName || "provided text").slice(0, 180)}\n\n` +
          `Content:\n${fileText}`
      }
    ], 1400);

    return json({
      answer,
      task: {
        type: "file_analysis",
        status: "completed"
      }
    });
  }

  /* AUTOMATIC D1 RETRIEVAL */

  const knowledge = await searchKnowledge(
    env,
    message,
    body.knowledge || []
  );

  const d1Knowledge = knowledge.filter(
    item => item.retrievalSource === "d1"
  );
  const browserKnowledge = knowledge.filter(
    item => item.retrievalSource === "browser"
  );

  const context = knowledge.map(item =>
    `RETRIEVAL SOURCE: ${item.retrievalSource === "d1"
      ? "D1 PERSISTENT DATABASE"
      : "BROWSER LOCAL KNOWLEDGE"}\n` +
    `KNOWLEDGE ID: ${item.id || "ID unavailable"}\n` +
    `TITLE: ${item.title}\n` +
    `SOURCE: ${item.sourceUrl || "saved knowledge"}\n` +
    `SUMMARY:\n${item.summary || ""}\n` +
    `FULL TEXT:\n${item.fullText || ""}`
  ).join("\n\n--------------------\n\n").slice(0, 9000);

  const history = normalizeHistory(
    body.history,
    message
  );

  const system = `
You are A+ GPT, an instruction-following AI assistant.

AVAILABLE CAPABILITIES:
1. Topic research through Hindi and English Wikipedia.
2. Learning readable public HTML/text websites.
3. Preparing topic study notes.
4. Analyzing text-based files supplied by the frontend.
5. Searching saved knowledge in D1 when available.
6. Answering questions and planning tasks.

BEHAVIOR RULES:
- Understand Hindi, Hinglish and English.
- Reply in the user's language.
- For greetings, respond naturally and briefly.
- Treat ordinary messages, questions, lessons and coding exercises as normal chat.
- Do not start research merely because the user mentions research, learning, studying, a language or a programming topic.
- Research is started only when the user explicitly sends the /research command.
- Website or topic learning is started only when the user explicitly sends the /learn command.
- File analysis is started only when the user explicitly sends the /analyze command or attaches a supported file for analysis.
- Do not create or save knowledge notes during normal chat.
- Ask approval when saving is configured to require approval.
- Never reveal chain-of-thought, private reasoning, hidden analysis, internal drafts or metadata.
- Never reveal reasoning_content.
- Never claim a task is completed unless the corresponding operation actually ran.
- Learning means creating searchable knowledge notes. It does not modify model weights.
- Do not invent research sources.
- Do not claim to search the entire internet. Current research uses Wikipedia only.
- Do not pretend that unsupported features exist.
- Binary AC7 editing and desktop control are not installed in this deployment.
- Distinguish completed work from pending work.
- When saved knowledge is supplied, use it as retrieved reference material.
- Never claim a knowledge note was retrieved unless it appears in the supplied SAVED KNOWLEDGE context.
- When asked for a knowledge ID, return the actual KNOWLEDGE ID from the supplied context.
- Clearly distinguish D1 persistent database knowledge, browser local knowledge, and your own general model knowledge.
- Do not label general model knowledge as D1 knowledge.
- If D1 knowledge is relevant, include a heading "D1 से मिली जानकारी" and state the exact matching note title and ID when available.
- If browser-local knowledge is used, identify it under "Browser localStorage से मिली जानकारी"; never call it D1.
- Put explanations or additions based on your general model knowledge under "AI की सामान्य जानकारी / व्याख्या".
- If no relevant D1 note was supplied, say "इस सवाल के लिए D1 में कोई matching note नहीं मिला" when the user asks about saved knowledge. Do not imply that D1 was searched successfully if the database search failed.
- Do not force these headings for simple greetings or unrelated casual replies. For ordinary answers, add a short source note only when retrieved knowledge materially contributed.

SAVED KNOWLEDGE WITH SOURCE LABELS:
${context || "(No matching saved knowledge was found.)"}
`;

  const answer = await runAI(env, [
    { role: "system", content: system },
    ...history,
    { role: "user", content: message }
  ], 1100);

  return json({
    answer,
    task: {
      type: "assistant_task",
      status: "answered"
    },
    knowledgeUsed: knowledge.length,
    knowledgeSources: knowledge.map(item => ({
      id: item.id || null,
      title: item.title || "Untitled",
      source: item.retrievalSource === "d1"
        ? "D1 persistent database"
        : "Browser localStorage"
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
    return new Response(null, {
      status: 204,
      headers: CORS
    });
  }

  /* HEALTH */

  if (req.method === "GET" && path.endsWith("/health")) {
    return json({
      status: "ok",
      app: "A+ GPT Agent Engine",
      version: VERSION,
      ai: !!env.AI,
      d1: !!env.DB
    });
  }

  /* PUBLIC LOGIN */

  if (path.endsWith("/auth/login")) {
    return handleLogin(req, env);
  }

  /* PRIVATE ROUTES */

  if (!(await verifySession(req, env))) {
    return json({
      error: "Authentication required. Please log in again.",
      code: "AUTH_REQUIRED"
    }, 401);
  }

  /* SKILLS */

  if (req.method === "GET" && path.endsWith("/skills")) {
    return json({
      skills: [
        {
          id: "web-research",
          name: "Topic research",
          status: "available",
          scope: "Hindi and English Wikipedia; explicit /research command only"
        },
        {
          id: "website-learning",
          name: "Website learning",
          status: "available",
          scope: "Readable public HTML/text URLs; explicit /learn command"
        },
        {
          id: "topic-learning",
          name: "Topic study notes",
          status: "available",
          scope: "Research and prepare notes; explicit /learn command"
        },
        {
          id: "text-file-analysis",
          name: "Text file analysis",
          status: "available",
          scope: "Text, Markdown, CSV, JSON, HTML, XML, JS and PY"
        },
        {
          id: "knowledge-retrieval",
          name: "Knowledge retrieval",
          status: env.DB ? "persistent" : "browser-only",
          scope: "Automatic D1 retrieval when bound, plus frontend knowledge"
        },
        {
          id: "binary-file-editing",
          name: "Binary file editing",
          status: "not-installed",
          scope: "Requires a format-specific parser and writer"
        },
        {
          id: "desktop-control",
          name: "Desktop control",
          status: "not-installed",
          scope: "Requires an authorized computer-control tool"
        }
      ]
    });
  }

  /* KNOWLEDGE LIST */

  if (req.method === "GET" && path.endsWith("/knowledge")) {
    if (!env.DB) {
      return json({
        persistent: false,
        entries: []
      });
    }

    const limit = Math.min(
      50,
      Math.max(
        1,
        Number(url.searchParams.get("limit") || 20)
      )
    );

    const result = await env.DB.prepare(
      `SELECT id,title,content,source_url,keywords,created_at
       FROM knowledge
       WHERE user_id=?
       ORDER BY created_at DESC
       LIMIT ?`
    ).bind(OWNER_ID, limit).all();

    return json({
      persistent: true,
      entries: (result.results || []).map(decodeKnowledgeRow)
    });
  }

  if (req.method !== "POST") {
    return json({
      error: "Method not allowed.",
      path
    }, 405);
  }

  let body;

  try {
    body = await req.json();
  } catch {
    return json({ error: "Invalid JSON body." }, 400);
  }

  try {
    /* CHAT AND TASK */

    if (
      path.endsWith("/chat") ||
      path.endsWith("/task")
    ) {
      return await handleTask(req, env, body);
    }

    /* RESEARCH */

    if (path.endsWith("/research")) {
      const result = await research(env, body.query);
      return json(result);
    }

    /* LEARN */

    if (path.endsWith("/learn")) {
      let source;

      if (body.url) {
        source = await readWebsite(String(body.url));
      } else {
        const text = String(body.text || "").slice(0, 18000);

        if (!text.trim()) {
          return json({
            error: "Provide a URL or readable document text."
          }, 400);
        }

        source = {
          title: String(
            body.title || "Uploaded document"
          ).slice(0, 180),
          url: String(
            body.sourceUrl || "uploaded-document"
          ),
          text
        };
      }

      return json(
        await prepareLearning(env, source, body.mode)
      );
    }

    /* SAVE KNOWLEDGE */

    if (path.endsWith("/knowledge/save")) {
      if (
        !body.entry?.id ||
        !body.entry?.summary
      ) {
        return json({
          error: "Knowledge entry is incomplete."
        }, 400);
      }

      const entry = await saveEntry(env, body.entry);

      return json({
        saved: true,
        entry,
        persistent: !!env.DB
      });
    }

    /* SEARCH KNOWLEDGE */

    if (path.endsWith("/knowledge/search")) {
      const entries = await searchKnowledge(
        env,
        body.query || "",
        []
      );

      return json({
        persistent: !!env.DB,
        entries
      });
    }

    /* ANALYZE */

    if (path.endsWith("/analyze")) {
      return await handleTask(
        req,
        env,
        {
          ...body,
          instruction:
            body.instruction ||
            "Analyze the attached text file."
        }
      );
    }

    return json({
      error: "Unknown API route.",
      path
    }, 404);

  } catch (error) {
    const errorName = String(error?.name || "Error");
    const errorMessage = String(
      error?.message || "Unknown server error."
    ).slice(0, 2000);

    const errorStack = String(
      error?.stack || "Stack trace unavailable."
    ).slice(0, 5000);

    // Diagnostic logging: never log passwords, tokens or request bodies.
    console.error("A+ GPT SERVER DIAGNOSTIC", {
      path,
      errorName,
      errorMessage,
      errorStack,
      timestamp: new Date().toISOString()
    });

    return json({
      error: errorMessage,
      errorName
    }, 500);
  }
}

/* ================================
   CLOUDFLARE ENTRY POINT
================================ */

export default {
  async fetch(request, env) {
    return route(request, env);
  }
};
