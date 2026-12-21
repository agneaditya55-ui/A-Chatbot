# A+ GPT upgrade (free-tier oriented)

## Files
- `index.html`: replace the existing GitHub Pages `index.html` with this file.
- `worker.js`: Cloudflare Worker API.
- `wrangler.toml`: Worker config (Workers AI binding).
- `schema.sql`: optional D1 knowledge table.
- `README.md`: deployment steps.

## Deploy Worker
1. In Cloudflare Dashboard → Workers & Pages → Create Worker. Paste `worker.js` or deploy with Wrangler.
2. Enable Workers AI and add the binding named **AI**.
3. (Optional but recommended for server-side persistence) Create a D1 database named `aplus-gpt-knowledge`, run `schema.sql`, and bind it as **DB**.
4. Deploy the Worker. Its API URL is `https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/api`.
5. Open the GitHub Pages app → Settings → paste that URL → Save settings.

## Important
- The frontend saves chat and its knowledge backup in this browser's localStorage. Use Export knowledge backup regularly.
- Automatic learning stores approved source summaries in D1 only when D1 is bound; approval mode waits for a user click.
- Research currently uses Wikipedia's public search/extract API. It is real source-backed research but not a general search engine. Broader web search can be added by binding a search provider/API later.
- File learning in this build supports TXT, MD, CSV, JSON, HTML, XML, LOG, JS and PY text files up to 2 MB. PDF/DOCX parsing is not included yet.
- No paid API key is required for Worker AI, but Cloudflare free allocations and model availability/limits can change. This is not unlimited.
- Never put Cloudflare API tokens in `index.html`. Configure secrets/bindings in Cloudflare.
