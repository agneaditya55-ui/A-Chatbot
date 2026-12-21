/**
 * A+ GPT Agent Engine v1.2.0
 * Cloudflare Workers AI
 *
 * Required binding: AI
 * Optional binding: DB (D1)
 */

const VERSION = "1.2.0";
const MODEL = "@cf/google/gemma-4-26b-a4b-it-external";

const APP_ORIGIN = "https://agneaditya55-ui.github.io";

const CORS = {
  "access-control-allow-origin": APP_ORIGIN,
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type,authorization",
  "access-control-max-age": "86400",
  "vary": "Origin"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS,
      "content-type": "application/json; charset=utf-8"
    }
  });
}

/* ------------------------------
   OWNER LOGIN / SESSION SECURITY
-------------------------------- */

const SESSION_LIFETIME_SECONDS = 12 * 60 * 60;
const encoder = new TextEncoder();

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
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function getSessionKey(env) {
  const secret = String(env.SESSION_SECRET || "");

  if (secret.length < 32) {
    throw new Error(
      "SESSION_SECRET is missing or too short. Set a random secret of at least 32 characters."
    );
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
    sub: "owner",
    iat: now,
    exp: now + SESSION_LIFETIME_SECONDS
  };

  const encodedPayload = base64UrlEncode(
    encoder.encode(JSON.stringify(payload))
  );

  const key = await getSessionKey(env);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(encodedPayload)
  );

  return encodedPayload + "." + base64UrlEncode(
    new Uint8Array(signature)
  );
}

async function verifySession(env, token) {
  try {
    if (!token || typeof token !== "string") return false;

    const parts = token.split(".");
    if (parts.length !== 2) return false;

    const [payloadPart, signaturePart] = parts;

    const key = await getSessionKey(env);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      base64UrlDecode(signaturePart),
      encoder.encode(payloadPart)
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(base64UrlDecode(payloadPart))
    );

    const now = Math.floor(Date.now() / 1000);

    return (
      payload.sub === "owner" &&
      Number.isFinite(payload.exp) &&
      payload.exp > now &&
      Number.isFinite(payload.iat) &&
      payload.iat <= now + 60
    );

  } catch {
    return false;
  }
}

function getBearerToken(request) {
  const header = request.headers.get("authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

async function requireOwner(request, env) {
  const token = getBearerToken(request);

  if (!token) {
    return json({ error: "Login required.", code: "AUTH_REQUIRED" }, 401);
  }

  const valid = await verifySession(env, token);

  if (!valid) {
    return json({
      error: "Session expired or invalid. Please login again.",
      code: "SESSION_INVALID"
    }, 401);
  }

  return null;
}

/* ------------------------------
   AI ENGINE
-------------------------------- */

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

async function runAI(env, messages, maxTokens = 1200) {
  if (!env.AI) {
    throw new Error("Cloudflare Workers AI binding 'AI' is missing.");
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
    typeof result?.result === "string" ? result.result : undefined,
    result?.content
  ];

  const answer = candidates.find(
    value => typeof value === "string" && value.trim().length > 0
  );

  if (!answer) {
    throw new Error(
      "AI returned an unsupported or empty response format."
    );
  }

  return answer.trim();
}

/* ------------------------------
   URL SECURITY
-------------------------------- */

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

/* ------------------------------
   WEBSITE READING
-------------------------------- */

async function readWebsite(raw) {
  const url = safeUrl(raw);

  const response = await fetch(url.toString(), {
    headers: {
      "user-agent": "APlusGPT-Agent/1.2",
      "accept": "text/html,text/plain,application/xhtml+xml"
    },
    redirect: "follow",
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error(`Website returned HTTP ${response.status}.`);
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

/* ------------------------------
   WIKIPEDIA RESEARCH
-------------------------------- */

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
      "user-agent": "APlusGPT-Agent/1.2",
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
      "Research sources could not be retrieved from Hindi or English Wikipedia. " +
      "Check external fetch availability. " +
      errors.slice(0, 2).join("; ")
    );
  }

  const material = sources.map(source =>
    `SOURCE: ${source.title}\n` +
    `URL: ${source.url}\n` +
    `${source.text}`
  ).join("\n\n---\n\n").slice(0, 26000);

  const answer = await runAI(env, [
    {
      role: "system",
      content:
        "You are A+ GPT Research Assistant. " +
        "Use the supplied source material for factual claims. " +
        "Organize language research into grammar, vocabulary, " +
        "sentence formation, examples, common mistakes and exercises. " +
        "Clearly identify teaching examples. " +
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

/* ------------------------------
   CHAT HISTORY
-------------------------------- */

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

/* ------------------------------
   KNOWLEDGE STORAGE
-------------------------------- */

async function searchKnowledge(env, query, clientKnowledge = []) {
  const local = Array.isArray(clientKnowledge)
    ? clientKnowledge.slice(0, 5)
    : [];

  if (!env.DB) return local;

  const terms = String(query || "")
    .toLowerCase()
    .split(/[^a-z0-9\u0900-\u097f]+/i)
    .filter(term => term.length > 1)
    .slice(0, 5);

  if (!terms.length) {
    const result = await env.DB.prepare(
      `SELECT id,title,summary,
       full_text AS fullText,
       source_url AS sourceUrl,
       keywords,created_at AS createdAt
       FROM knowledge
       ORDER BY created_at DESC LIMIT 5`
    ).all();

    return [
      ...(result.results || []),
      ...local
    ].slice(0, 8);
  }

  const clauses = terms.map(() =>
    "(LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(keywords) LIKE ?)"
  ).join(" OR ");

  const binds = terms.flatMap(term => [
    `%${term}%`,
    `%${term}%`,
    `%${term}%`
  ]);

  const result = await env.DB.prepare(
    `SELECT id,title,summary,
     full_text AS fullText,
     source_url AS sourceUrl,
     keywords,created_at AS createdAt
     FROM knowledge
     WHERE ${clauses}
     ORDER BY created_at DESC LIMIT 6`
  ).bind(...binds).all();

  return [
    ...(result.results || []),
    ...local
  ].slice(0, 8);
}

async function saveEntry(env, entry) {
  if (env.DB) {
    await env.DB.prepare(
      `INSERT INTO knowledge
       (id,title,summary,full_text,source_url,keywords,created_at)
       VALUES (?,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET
       title=excluded.title,
       summary=excluded.summary,
       full_text=excluded.full_text,
       source_url=excluded.source_url,
       keywords=excluded.keywords,
       created_at=excluded.created_at`
    ).bind(
      entry.id,
      entry.title,
      entry.summary,
      entry.fullText || "",
      entry.sourceUrl || "",
      JSON.stringify(entry.keywords || []),
      entry.createdAt || Date.now()
    ).run();
  }

  return entry;
}

/* ------------------------------
   LEARNING ENGINE
-------------------------------- */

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

/* ------------------------------
   INTENT DETECTION
-------------------------------- */

function detectIntent(message) {
  const q = String(message || "").trim();

  const url = q.match(/https?:\/\/[^\s]+/i)?.[0]
    ?.replace(/[),.;]+$/, "");

  if (
    url &&
    /(learn|study|read|website|site|seekh|sikh|padh|analyse|analyze)/i.test(q)
  ) {
    return {
      type: "learn_url",
      url
    };
  }

  if (/^\/research\s+/i.test(q)) {
    return {
      type: "research",
      query: q.replace(/^\/research\s+/i, "")
    };
  }

  if (
    /(research|search the web|internet par research|web par research|dhundh kar batao|find out about)/i.test(q)
  ) {
    return {
      type: "research",
      query: q.replace(
        /^(please\s+)?(research|search the web|internet par research|web par research)\s*/i,
        ""
      ).slice(0, 500) || q
    };
  }

  const isHindi = /(hindi|हिन्दी|हिंदी)/i.test(q);

  const learningVerb =
    /(learn|study|seekh|sikh|sikho|padh|teach yourself|go and learn|jao)/i.test(q);

  if (learningVerb && isHindi) {
    const detailed = /(grammar|vyakaran|व्याकरण|vocabulary|shabd|शब्द|sentence|vakya|वाक्य|mistake|galti|गलती)/i.test(q);

    return {
      type: "learn_topic",
      topic: detailed
        ? "Hindi grammar, vocabulary, sentence formation and common mistakes"
        : "Hindi language"
    };
  }

  const topicMatch = q.match(
    /\b(hindi|english|sanskrit|python|javascript|programming|mathematics|math|science|history|geography|music theory)\b/i
  );

  if (learningVerb && topicMatch) {
    return {
      type: "learn_topic",
      topic: topicMatch[0]
    };
  }

  if (/^\/learn\s+/i.test(q)) {
    return {
      type: "learn_topic",
      topic: q.replace(/^\/learn\s+/i, "").slice(0, 300)
    };
  }

  if (/^\/analyze\s+/i.test(q) || /^\/analyse\s+/i.test(q)) {
    return { type: "analyze" };
  }

  return { type: "chat" };
}

/* ------------------------------
   TASK HANDLER
-------------------------------- */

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

  const knowledge = await searchKnowledge(
    env,
    message,
    body.knowledge || []
  );

  const context = knowledge.map(item =>
    `TITLE: ${item.title}\n` +
    `SOURCE: ${item.sourceUrl || "saved knowledge"}\n` +
    `${item.summary || ""}`
  ).join("\n\n").slice(0, 9000);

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
5. Searching saved knowledge when available.
6. Answering questions and planning tasks.

BEHAVIOR RULES:
- Understand Hindi, Hinglish and English.
- Reply in the user's language.
- For greetings, respond naturally and briefly.
- When the user gives a clear task, perform available steps immediately.
- Do not ask "Should I start?" for ordinary tasks.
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

SAVED KNOWLEDGE:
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
    knowledgeUsed: knowledge.length
  });
}

/* ------------------------------
   MAIN ROUTER
-------------------------------- */

async function route(req, env) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (req.method === "OPTIONS") {
    const origin = req.headers.get("origin");

    if (origin && origin !== APP_ORIGIN) {
      return new Response(null, { status: 403 });
    }

    return new Response(null, {
      status: 204,
      headers: CORS
    });
  }

  /* PUBLIC HEALTH */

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

  if (req.method === "POST" && path.endsWith("/auth/login")) {
    let loginBody;

    try {
      loginBody = await req.json();
    } catch {
      return json({ error: "Invalid JSON body." }, 400);
    }

    const configuredPassword = String(env.APP_PASSWORD || "");
    const suppliedPassword = String(loginBody.password || "");

    if (!configuredPassword) {
      return json({
        error: "APP_PASSWORD secret is not configured."
      }, 500);
    }

    if (!suppliedPassword || suppliedPassword !== configuredPassword) {
      return json({ error: "Incorrect password." }, 401);
    }

    try {
      const token = await createSession(env);

      return json({
        success: true,
        token,
        expiresIn: SESSION_LIFETIME_SECONDS
      });

    } catch (error) {
      return json({ error: error.message }, 500);
    }
  }

  /* AUTHENTICATE ALL OTHER ROUTES */

  const authError = await requireOwner(req, env);

  if (authError) return authError;

  /* SKILLS */

  if (req.method === "GET" && path.endsWith("/skills")) {
    return json({
      skills: [
        {
          id: "web-research",
          name: "Topic research",
          status: "available",
          scope: "Hindi and English Wikipedia"
        },
        {
          id: "website-learning",
          name: "Website learning",
          status: "available",
          scope: "Readable public HTML/text URLs"
        },
        {
          id: "topic-learning",
          name: "Topic study notes",
          status: "available",
          scope: "Research and prepare knowledge notes"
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
          scope: "D1 when bound, otherwise frontend-provided knowledge"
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
      `SELECT id,title,summary,
       source_url AS sourceUrl,
       created_at AS createdAt
       FROM knowledge
       ORDER BY created_at DESC
       LIMIT ?`
    ).bind(limit).all();

    return json({
      persistent: true,
      entries: result.results || []
    });
  }

  if (req.method !== "POST") {
    return json({
      error: "Method not allowed",
      path
    }, 405);
  }

  let body;

  try {
    body = await req.json();
  } catch {
    return json({
      error: "Invalid JSON body."
    }, 400);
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
        source = await readWebsite(
          String(body.url)
        );
      } else {
        const text = String(
          body.text || ""
        ).slice(0, 18000);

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
        await prepareLearning(
          env,
          source,
          body.mode
        )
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

      const entry = await saveEntry(
        env,
        body.entry
      );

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
    return json({
      error: error?.message || "Server error."
    }, 500);
  }
}

/* ------------------------------
   CLOUDFLARE ENTRY POINT
-------------------------------- */

export default {
  async fetch(request, env) {
    return route(request, env);
  }
};
