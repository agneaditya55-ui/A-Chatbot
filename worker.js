/**
 * A+ GPT Worker API
 * Bind Workers AI as AI and (optionally) D1 as DB. Keep all provider secrets in Worker secrets.
 */
/**
 * A+ GPT Agent Engine v1
 * Cloudflare Worker + Workers AI. D1 is optional.
 *
 * Routes:
 *   GET  /health
 *   GET  /skills
 *   GET  /knowledge
 *   POST /chat             (backward-compatible; routes through task engine)
 *   POST /task
 *   POST /research
 *   POST /learn
 *   POST /knowledge/save
 *   POST /knowledge/search
 *   POST /analyze
 */
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type,authorization"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { ...CORS, "content-type": "application/json; charset=utf-8" }
});

const clean = (s) => String(s || "")
  .replace(/<script[\s\S]*?<\/script>/gi, " ")
  .replace(/<style[\s\S]*?<\/style>/gi, " ")
  .replace(/<[^>]+>/g, " ")
  .replace(/&nbsp;/g, " ")
  .replace(/&amp;/g, "&")
  .replace(/&#39;/g, "'")
  .replace(/&quot;/g, '"')
  .replace(/\s+/g, " ")
  .trim();

function safeUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw Error("Invalid URL."); }
  if (!["http:", "https:"].includes(u.protocol)) throw Error("Only HTTP and HTTPS URLs are allowed.");
  if (u.username || u.password) throw Error("URLs containing credentials are not allowed.");
  const h = u.hostname.toLowerCase();
  if (
    h === "localhost" || h.endsWith(".localhost") || h === "127.0.0.1" ||
    h === "0.0.0.0" || h === "::1" || h.startsWith("10.") ||
    h.startsWith("192.168.") || /^172\.(1[6-9]|2\d|3[01])\./.test(h)
  ) throw Error("Private network URLs are blocked.");
  return u;
}

async function readWebsite(raw) {
  const u = safeUrl(raw);
  const res = await fetch(u.toString(), {
    headers: {
      "user-agent": "APlusGPT-Agent/1.0",
      "accept": "text/html,text/plain,application/xhtml+xml"
    },
    redirect: "follow",
    signal: AbortSignal.timeout(12000)
  });
  if (!res.ok) throw Error(`Website returned HTTP ${res.status}.`);
  const type = res.headers.get("content-type") || "";
  if (!/text\/html|text\/plain|application\/xhtml\+xml/i.test(type)) {
    throw Error("This URL does not return readable HTML or text.");
  }
  const rawText = (await res.text()).slice(0, 1_000_000);
  const title = (rawText.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || u.hostname;
  return {
    title: clean(title).slice(0, 180),
    url: u.toString(),
    text: clean(rawText).slice(0, 18000)
  };
}

async function wikiSearch(q) {
  const url = "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=" +
    encodeURIComponent(q) + "&format=json&srlimit=5";
  const res = await fetch(url, { headers: { "user-agent": "APlusGPT-Agent/1.0 (research assistant)" } });
  if (!res.ok) throw Error(`Research provider returned HTTP ${res.status}.`);
  const data = await res.json();
  return data.query?.search || [];
}

async function wikiExtract(title) {
  const url = "https://en.wikipedia.org/w/api.php?action=query&prop=extracts&explaintext=1&titles=" +
    encodeURIComponent(title) + "&format=json";
  const res = await fetch(url, { headers: { "user-agent": "APlusGPT-Agent/1.0" } });
  if (!res.ok) return "";
  const data = await res.json();
  return Object.values(data.query?.pages || {})[0]?.extract || "";
}

async function runAI(env, messages, maxTokens = 950) {
  if (!env.AI) throw Error("Workers AI binding 'AI' is missing.");
  const model = env.AI_MODEL || "@cf/google/gemma-4-26b-a4b-it-external";
  const result = await env.AI.run(model, {
    messages,
    max_tokens: maxTokens,
    temperature: 0.25
  });
  const answer = result?.response ?? result?.result?.response ?? result?.result;
  if (typeof answer === "string") return answer;
  if (answer != null) return JSON.stringify(answer);
  return JSON.stringify(result);
}

function normalizeHistory(history, currentMessage) {
  const safe = (Array.isArray(history) ? history : [])
    .filter(m => m && (m.role === "user" || m.role === "assistant"))
    .slice(-12)
    .map(m => ({
      role: m.role,
      content: String(m.content || "").slice(0, 3500)
    }));
  // The current message is sent last. Remove a duplicate if the frontend already included it.
  if (safe.length && safe[safe.length - 1].role === "user" &&
      safe[safe.length - 1].content === currentMessage) safe.pop();
  return safe;
}

async function searchKnowledge(env, query, clientKnowledge = []) {
  const local = Array.isArray(clientKnowledge) ? clientKnowledge.slice(0, 5) : [];
  if (!env.DB) return local;
  const terms = String(query || "").toLowerCase().split(/[^a-z0-9\u0900-\u097f]+/i)
    .filter(x => x.length > 2).slice(0, 4);
  if (!terms.length) {
    const r = await env.DB.prepare(
      "SELECT id,title,summary,full_text AS fullText,source_url AS sourceUrl,keywords,created_at AS createdAt FROM knowledge ORDER BY created_at DESC LIMIT 5"
    ).all();
    return [...(r.results || []), ...local].slice(0, 8);
  }
  const clauses = terms.map(() => "(LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(keywords) LIKE ?)").join(" OR ");
  const binds = terms.flatMap(t => [`%${t}%`, `%${t}%`, `%${t}%`]);
  const r = await env.DB.prepare(
    `SELECT id,title,summary,full_text AS fullText,source_url AS sourceUrl,keywords,created_at AS createdAt FROM knowledge WHERE ${clauses} ORDER BY created_at DESC LIMIT 6`
  ).bind(...binds).all();
  return [...(r.results || []), ...local].slice(0, 8);
}

async function saveEntry(env, entry) {
  if (env.DB) {
    await env.DB.prepare(
      `INSERT INTO knowledge (id,title,summary,full_text,source_url,keywords,created_at)
       VALUES (?,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET title=excluded.title,summary=excluded.summary,
       full_text=excluded.full_text,source_url=excluded.source_url,
       keywords=excluded.keywords,created_at=excluded.created_at`
    ).bind(
      entry.id, entry.title, entry.summary, entry.fullText || "",
      entry.sourceUrl || "", JSON.stringify(entry.keywords || []),
      entry.createdAt || Date.now()
    ).run();
  }
  return entry;
}

async function research(env, query) {
  const q = String(query || "").trim().slice(0, 500);
  if (!q) throw Error("Research query is required.");
  const hits = await wikiSearch(q);
  const sources = [];
  let material = "";
  for (const hit of hits.slice(0, 4)) {
    const extract = (await wikiExtract(hit.title)).slice(0, 4200);
    if (!extract) continue;
    const url = "https://en.wikipedia.org/wiki/" + encodeURIComponent(hit.title.replace(/ /g, "_"));
    sources.push({ title: hit.title, url });
    material += `\n\nSOURCE: ${hit.title}\nURL: ${url}\n${extract}`;
  }
  if (!material) throw Error("No readable Wikipedia research sources were found. Try a more specific query.");
  const answer = await runAI(env, [
    {
      role: "system",
      content: "You are A+ GPT Research. Answer using only the supplied research material. Separate established facts from uncertainty. Cite the supplied source titles. Do not claim this is exhaustive web research; the current free research connector searches Wikipedia only."
    },
    { role: "user", content: `Research question: ${q}\n\nResearch material:\n${material}` }
  ], 1100);
  return { answer, sources, researchProvider: "Wikipedia", limitation: "This build currently searches Wikipedia, not the entire web." };
}

async function prepareLearning(env, source, mode) {
  if (!source.text?.trim()) throw Error("There is no readable source content to learn.");
  const summary = await runAI(env, [
    {
      role: "system",
      content: "Create a faithful, reusable knowledge note from the supplied source. Include key facts, definitions, useful procedures and uncertainty. Do not add facts not present in the source. Use clear headings and concise detail."
    },
    {
      role: "user",
      content: `Title: ${source.title}\nSource: ${source.url}\nContent:\n${source.text.slice(0, 15000)}`
    }
  ], 1100);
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
      saved: true, entry,
      answer: `I studied the source and saved a knowledge note: ${entry.title}`,
      sources: [{ title: source.title, url: source.url }]
    };
  }
  return {
    pendingApproval: true, entry, summary,
    message: `I prepared a knowledge note from "${entry.title}". Review it and approve saving.`,
    sources: [{ title: source.title, url: source.url }]
  };
}

async function learnFromTopic(env, topic, mode) {
  const result = await research(env, topic);
  const source = {
    title: `Study notes: ${topic}`,
    url: result.sources[0]?.url || "wikipedia-research",
    text: `Research topic: ${topic}\n\n${result.answer}\n\nSources:\n${result.sources.map(s => `${s.title}: ${s.url}`).join("\n")}`
  };
  const learned = await prepareLearning(env, source, mode);
  return {
    ...learned,
    answer: learned.saved
      ? `I researched "${topic}", prepared study notes and saved them. This is a knowledge note, not a change to my underlying model weights.\n\n${result.answer}`
      : `I researched "${topic}" and prepared study notes for your approval.\n\n${result.answer}`,
    sources: result.sources
  };
}

function detectIntent(message) {
  const q = String(message || "").trim();
  const url = q.match(/https?:\/\/[^\s]+/i)?.[0]?.replace(/[),.;]+$/, "");
  if (url && /(learn|study|read|website|site|seekh|sikh|padh|analyse|analyze)/i.test(q)) {
    return { type: "learn_url", url };
  }

  if (/^\/research\s+/i.test(q)) {
    return { type: "research", query: q.replace(/^\/research\s+/i, "") };
  }
  if (/(research|search the web|internet par research|web par research|dhundh kar batao|find out about)/i.test(q)) {
    return {
      type: "research",
      query: q.replace(/^(please\s+)?(research|search the web|internet par research|web par research)\s*/i, "").slice(0, 500) || q
    };
  }

  // Natural-language study commands, including "jao Hindi sikh ke aao".
  const languageOrTopic = q.match(/\b(hindi|english|sanskrit|python|javascript|programming|mathematics|math|science|history|geography|music theory)\b/i);
  const learningVerb = /(learn|study|seekh|sikh|sikho|padh|teach yourself|go and learn|jao)/i.test(q);
  if (learningVerb && languageOrTopic) {
    return { type: "learn_topic", topic: languageOrTopic[0] };
  }
  if (/^\/learn\s+/i.test(q)) {
    return { type: "learn_topic", topic: q.replace(/^\/learn\s+/i, "").slice(0, 300) };
  }

  if (/^\/analyze\s+/i.test(q) || /^\/analyse\s+/i.test(q)) return { type: "analyze" };
  return { type: "chat" };
}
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

  const fileText = String(body.fileText || body.text || "").slice(0, 18000);
  if (intent.type === "analyze" || (fileText && body.fileName)) {
    if (!fileText.trim()) throw Error("Attach a readable text file and send /analyze, or use /learnfile to save it as knowledge.");
    const answer = await runAI(env, [
      {
        role: "system",
        content: "You are A+ GPT's file-analysis skill. Inspect the supplied text carefully. Explain its format and structure, identify anomalies and propose safe next steps. Never claim to have modified or generated a file unless a real file-writing tool did so. If the data is binary or incomplete, say so."
      },
      {
        role: "user",
        content: `Task: ${message}\nFile: ${String(body.fileName || "provided text").slice(0, 180)}\n\nContent:\n${fileText}`
      }
    ], 1300);
    return json({ answer, task: { type: "file_analysis", status: "completed" } });
  }

  const knowledge = await searchKnowledge(env, message, body.knowledge || []);
  const context = knowledge.map(k =>
    `TITLE: ${k.title}\nSOURCE: ${k.sourceUrl || "saved knowledge"}\n${k.summary || ""}`
  ).join("\n\n").slice(0, 9000);

  const history = normalizeHistory(body.history, message);
  const system = `You are A+ GPT, an instruction-following assistant with a small set of real tools.
Your job is to understand the user's goal, plan when useful, and carry out supported tasks instead of merely chatting.
Available skills in this deployment:
1. Research a topic using Wikipedia search/extract and provide source links.
2. Learn a public website URL into a structured note.
3. Learn a topic by researching Wikipedia and preparing a reusable study note.
4. Analyze text-based files supplied in the request.
5. Search saved knowledge when D1 is connected or when the browser supplies local knowledge.
6. Answer and plan general tasks using the AI model.

Rules:
- Never claim a task is completed unless the corresponding tool actually ran.
- Never claim to have changed your model weights. Learning here means saving searchable knowledge notes.
- For unsupported actions (such as directly controlling a PC, editing binary keyboard rhythm files, or uploading to a third-party account), explain the missing skill/tool and request the needed source format or data. Offer the closest real action you can perform.
- For multi-step requests, provide a concise execution plan and distinguish completed steps from pending steps.
- Reply in the user's language. Be practical, precise and honest.
Saved knowledge context:
${context || "(No matching saved knowledge was found.)"}`;

  const answer = await runAI(env, [
    { role: "system", content: system },
    ...history,
    { role: "user", content: message }
  ], 950);

  return json({
    answer,
    task: { type: "assistant_task", status: "answered" },
    knowledgeUsed: knowledge.length
  });
}

async function route(req, env) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });

  if (req.method === "GET" && path.endsWith("/health")) {
    return json({
      status: "ok",
      app: "A+ GPT Agent Engine",
      version: "1.0.0",
      ai: !!env.AI,
      d1: !!env.DB
    });
  }

  if (req.method === "GET" && path.endsWith("/skills")) {
    return json({
      skills: [
        { id: "web-research", name: "Topic research", status: "available", scope: "Wikipedia search and source-backed summaries" },
        { id: "website-learning", name: "Website learning", status: "available", scope: "Readable public HTML/text URLs" },
        { id: "topic-learning", name: "Topic study notes", status: "available", scope: "Research a topic and save a knowledge note" },
        { id: "text-file-analysis", name: "Text file analysis", status: "available", scope: "Text, Markdown, CSV, JSON, HTML, XML, JS and PY supplied by frontend" },
        { id: "knowledge-retrieval", name: "Knowledge retrieval", status: env.DB ? "persistent" : "browser-only", scope: "D1 search when database is bound; otherwise frontend-provided knowledge" },
        { id: "binary-file-editing", name: "Binary file editing", status: "not-installed", scope: "Requires a format-specific parser/writer and test fixtures" },
        { id: "desktop-control", name: "Desktop control", status: "not-installed", scope: "Requires a separately authorized computer-control tool" }
      ]
    });
  }

  if (req.method === "GET" && path.endsWith("/knowledge")) {
    if (!env.DB) return json({ persistent: false, entries: [] });
    const limit = Math.min(50, Math.max(1, Number(url.searchParams.get("limit") || 20)));
    const result = await env.DB.prepare(
      "SELECT id,title,summary,source_url AS sourceUrl,created_at AS createdAt FROM knowledge ORDER BY created_at DESC LIMIT ?"
    ).bind(limit).all();
    return json({ persistent: true, entries: result.results || [] });
  }

  if (req.method !== "POST") return json({ error: "Method not allowed", path }, 405);

  let body;
  try { body = await req.json(); }
  catch { return json({ error: "Invalid JSON body." }, 400); }

  try {
    if (path.endsWith("/chat") || path.endsWith("/task")) {
      return await handleTask(req, env, body);
    }

    if (path.endsWith("/research")) {
      const result = await research(env, body.query);
      return json(result);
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
      return json({ saved: true, entry, persistent: !!env.DB });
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
    return json({ error: error?.message || "Server error." }, 500);
  }
}

export default { fetch: route };
