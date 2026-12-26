# Garita MCP — remote server

This turns Garita MCP from "a page a human opens" into "something an AI agent can call directly." It exposes thirty-two tools that any MCP client can invoke — see the **Tools** section below for what each one does. All of them require an access key (free uses, then purchased credits) — see "Billing with an access key" further down. The web pages (`garita-mcp.html`, `garita-escudo/tool.html`) stay free and unlimited; that only applies to this server.

## Before you start: how this differs from the web page

The web page (`garita-mcp.html`) is opened by a person in a browser and works on its own, with nothing to keep running. **This is different**: it's a program that has to stay on all the time on some server with a public address (a URL), so other systems can call it over the internet. That brings a few new things the page never needed:

1. You need to "publish" it on a hosting service (Render, free, see below).
2. It needs a small database to remember access keys and their credits across restarts (Upstash, free, see below).
3. To charge real credits it needs a CoinGate account (the same one already chosen for Garita Labs).
4. You'll need GitHub, Render, Upstash and CoinGate accounts — all have a free plan and none ask for a credit card for what we need, except CoinGate once you switch on real (non-test) mode.

## Step by step to publish it (using Render, free, no card)

**1. Create a GitHub account** (if you don't have one yet): go to github.com, "Sign up", follow the steps with your email.

**2. Upload this folder to a new repository:**
   - On github.com, click "New repository" (green button).
   - Give it a name, e.g. `garita-mcp-server`. Private or public, doesn't matter.
   - Follow GitHub's instructions for "upload existing files" and drag in every file from this folder (`server.js`, `package.json`, the `lib/` folder, this `README.md`, and `.gitignore` — **don't** upload the `node_modules` folder if you see it, it's not needed; you also don't need to upload the `test-*.js` files, though it's fine if you do).

**3. Create a Render account:** go to render.com, "Get Started" — you can sign up directly with your GitHub account (easier, one click).

**4. Create the service:**
   - In the Render dashboard, "New +" → "Web Service".
   - Connect the `garita-mcp-server` repository you just uploaded.
   - Render will detect it's Node.js only. Leave the suggested values (Build command: `npm install`, Start command: `npm start`).
   - Choose the **Free** plan.
   - **Don't click "Create Web Service" yet** — first scroll down to "Environment Variables" on this same screen and follow the next step, so it starts up already configured.

## Billing with an access key (free uses + purchased credits)

Each client gets an **access key** (a long string starting with `gar_`). The first **5 calls are free** per key — a one-time allowance that never renews — and after that, every call to any of the thirty-two tools (`audit_mcp_server`, `simulate_approval`, `detect_poisoned_tool_descriptions`, `check_known_vulnerabilities`, `detect_tool_rug_pull`, `detect_poisoned_config_files`, `check_package_authenticity`, `detect_memory_poisoning`, `detect_ssrf_risk`, `detect_path_traversal_risk`, `detect_command_injection_risk`, `detect_sql_injection_risk`, `detect_token_passthrough_risk`, `detect_hardcoded_secrets_risk`, `detect_insecure_deserialization_risk`, `detect_toxic_flow_risk`, `detect_ssti_risk`, `detect_dynamic_code_risk`, `detect_dns_rebinding_risk`, `detect_missing_auth_risk`, `detect_mcp_stdio_launch_risk`, `detect_redos_risk`, `detect_session_hijack_risk`, `detect_oauth_audience_confusion_risk`, `detect_unbounded_allocation_risk`, `detect_cross_client_leak_risk`, `detect_sampling_hijack_risk`, `detect_output_schema_ssrf_risk`, `detect_excessive_agency_risk`, `detect_call_spoofing_risk`, `detect_single_point_of_failure_risk`, `detect_unicode_smuggling_risk`) consumes one credit. When credits run out, the server replies with a message explaining how to buy more — it never lets a call through uncharged when a charge is due. Exception: if `check_known_vulnerabilities` or `check_package_authenticity` fail because the external service they query (OSV.dev or the npm registry) didn't respond, that use/credit is refunded automatically — it isn't fair to charge the client for a failure that isn't theirs.

On top of that there's a **daily cap of 50 calls per key** (the `DAILY_CALL_LIMIT` constant in `lib/licensing.js`, easy to raise or lower), which applies **even if the key still has plenty of credits** — a separate protection, meant so an agent stuck in a buggy loop doesn't burn through a whole purchased credit pack in minutes. It resets on its own every day, with nothing for you to do.

The **enterprise package** (see the pricing table below) is the exception: besides adding credits, it permanently flags the key as exempt from that daily cap (`unlimitedDaily`, in `lib/licensing.js`) — meant for a client whose agents call the tools at a high, constant volume, where the 50/day cap would become a real business limitation rather than an abuse protection. Once granted, there's no way to remove it from the code (not even if credits later run out) — it's only granted by buying that package, or by hand from Upstash (see below).

This needs two things configured on the server: a place to remember keys and their credits (Upstash), and the connection to CoinGate to process payments.

### 5. Create a free Upstash database (to remember keys and credits)

Without this, the server "forgets" every key and credit every time it restarts or goes to sleep — unacceptable for real billing, so this step isn't optional.

1. Go to [upstash.com](https://upstash.com) and create a free account (you can use your GitHub account).
2. In the dashboard, create a new database: "Create Database" → give it a name (e.g. `garita-licencias`) → type **Redis** → pick the region closest to your Render server → **Free** plan.
3. Inside the database you just created, find the "REST API" section (or "Connect" → "REST API"). You'll see two values you need to copy:
   - `UPSTASH_REDIS_REST_URL`
   - `UPSTASH_REDIS_REST_TOKEN`

### 6. Create your CoinGate account and get the API token

If you already have a CoinGate account from when it was chosen for Garita Labs, you can reuse it.

1. To test first WITHOUT real money: create an account at [sandbox.coingate.com](https://sandbox.coingate.com) (a test copy, separate from the real account).
2. In that account's dashboard, find "API Apps" or "Integrations" → create a new App → it gives you an **API Token**. That's your test `COINGATE_API_TOKEN`.
3. When you're ready to charge real money, repeat the same process but on [coingate.com](https://coingate.com) (real account, identity verification included) and use that other token instead — they're two completely separate accounts and tokens, never mixed.
4. In that same App, under "Callbacks" or "Webhooks" settings, make sure the format is set to **JSON** (not form-encoded) — the server expects that format.

### 7. Set the environment variables in Render

Back on the Render service-creation screen (or under "Environment" if you already created it), add these variables:

| Variable | Value |
|---|---|
| `UPSTASH_REDIS_REST_URL` | the one you copied from Upstash |
| `UPSTASH_REDIS_REST_TOKEN` | the one you copied from Upstash |
| `COINGATE_API_TOKEN` | your CoinGate App's token (sandbox while testing, real once you're ready to actually charge) |
| `COINGATE_ENV` | `sandbox` while testing, `live` once you're charging for real |
| `PUBLIC_BASE_URL` | the public URL Render will give you, e.g. `https://garita-mcp-server.onrender.com` (if you don't know it yet, you can leave it blank and add it after Render gives you the URL — without this variable the server guesses its own URL, but it's more reliable to set it by hand) |
| `ANTHROPIC_API_KEY` | **only if you want to turn on Vigía** (see the "Vigía" section below) — your own Anthropic API key, not the client's. Without this variable, the rest of the server (the 32 tools via `/mcp`) works exactly the same; only `/vigia/analizar` replies with a 503 saying it still needs to be configured. |
| `VIGIA_MODEL` | optional — which Claude model Vigía uses (defaults to `claude-sonnet-4-5-20250929`). Change it if Anthropic releases a newer/cheaper model, with no code changes needed. |

Click "Create Web Service" (or save the variables if you'd already created it — Render restarts on its own).

**8. Wait a few minutes.** When it finishes, you'll get a URL like `https://garita-mcp-server.onrender.com`. If you set `PUBLIC_BASE_URL` before knowing the final URL, go back into "Environment" and correct it to match exactly, then save (Render restarts on its own).

**9. Check that it works:** open that URL in your browser — you should see the list of endpoints. If you see that, it's published.

### Credit packages and prices

Defined in `lib/coingate.js`, adjustable there whenever you want:

| Package | Credits | Price | Extra |
|---|---|---|---|
| `basico` | 50 uses | 5 USD | |
| `pro` | 300 uses | 25 USD | |
| `empresarial` | 5,000 uses | 300 USD | removes the 50-uses/day cap permanently on that key |

CoinGate charges its fee (1%) on top of the price — not subtracted in the table above, it's what the client pays.

### How a client gets their key and buys credits

1. **Get a free key:** `POST https://your-server.onrender.com/crear-llave` (no body). Returns the key and tells them to save it — it can't be recovered later if lost (they'd have to create a new one, starting over with another 5 free uses).
2. **Use it:** when connecting to the MCP server, send the header `Authorization: Bearer gar_...` with that key.
3. **Check remaining balance:** `GET https://your-server.onrender.com/consultar-llave?apiKey=gar_...` — returns free uses left, credits, and how many uses it's had today against the daily cap.
4. **Buy credits once they run out:** `POST https://your-server.onrender.com/comprar-creditos` with body `{ "apiKey": "gar_...", "pack": "basico" }` (or `"pro"`, or `"empresarial"` to also remove the daily cap). Returns a CoinGate `payment_url` (the client pays there, with crypto) and an `orderId` — as soon as CoinGate confirms the payment, the server credits the account on its own, with nothing for you to do manually.

### If payment takes a while to confirm

With crypto, it's normal for confirmation to take a while — anywhere from a couple of minutes to longer, depending on how congested that coin's network is at the time. That's not an error of any kind: meanwhile, the key simply has no credits until it's confirmed.

CoinGate notifies on its own as soon as it's confirmed (the webhook), and if for whatever reason our server doesn't receive that notice the first time (for example, if Render was "asleep" on the free plan), CoinGate automatically retries the notification for several days — so a confirmed payment should almost never get lost.

If a client writes in asking "I already paid, why haven't I gotten my credits?", you can check the real status right now (without waiting for the next retry) with: `GET https://your-server.onrender.com/verificar-pago?orderId=THE_ORDERID_RETURNED_BY_/comprar-creditos`. If CoinGate has already confirmed the payment, this credits it right there; if it's still "confirming", it tells you so and there's nothing else to do but wait.

### Issue a key by hand (for example, for a client who wrote to you directly)

If you want to gift someone credits without going through CoinGate (a courtesy, an extended trial), you can do it by calling Upstash's database directly from its web dashboard ("Data Browser" or "CLI" tab), with the command:

```
SET garita:key:gar_WHATEVER {"freeUsesRemaining":0,"credits":100,"createdAt":"2026-01-01T00:00:00.000Z"}
```

(replace `gar_WHATEVER` with a key you make up and send to the client, and `100` with however many credits you want to gift). To also gift the "enterprise" condition (no daily cap), add `"unlimitedDaily":true` to the same JSON.

## How an agent connects to it

Any MCP client (Claude, or another) connects by adding this URL as a "remote MCP server" (sometimes called a "connector"), pointing to `https://your-service.onrender.com/mcp`, **sending the header `Authorization: Bearer <key>`** with a key obtained from `/crear-llave`. Once connected, the agent sees all thirty-two tools and can call them on its own, with no person opening anything — each call automatically consumes a free use or a credit, and the error message itself explains to the agent (or whoever is configuring it) how to get more if they run out.

## Tools

Garita exposes the following MCP tools over `/mcp` (each one also callable directly by a connected agent; see **Vigía** below for the bundled agent that picks which of these to run for you):

- **audit_mcp_server** — Audits an MCP server manifest and returns a 0-100 trust score based on undeclared auth, unannotated destructive actions, excessive agency and free-form code fields.
- **simulate_approval** — Decides whether an agent action should auto-approve or be held for human review, based on a configurable policy (destructive actions, irreversible verbs, amount thresholds, free-form code).
- **detect_poisoned_tool_descriptions** — Scans MCP tool descriptions for hidden or injected instructions (invisible characters, Unicode steganography, homoglyphs, hidden pseudo-instruction blocks, data-exfiltration instructions). Also known as Garita Escudo.
- **check_known_vulnerabilities** — Checks a package (npm, PyPI, Go, crates.io, Maven, RubyGems and more) against OSV.dev for already-published CVEs and security advisories.
- **detect_tool_rug_pull** — Compares two versions of the same MCP manifest and flags when an already-approved tool's description changed after the fact ("rug-pull").
- **detect_poisoned_config_files** — Scans agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules, skills files) that get trusted immediately, for hidden or dangerous instructions, including credential-exfiltration triggers.
- **check_package_authenticity** — Flags npm packages that look like a freshly-published impostor: typosquatting, slopsquatting, suspicious install scripts, or a missing repo/README.
- **detect_memory_poisoning** — Reviews text headed into an agent's long-term memory for planted instructions designed to trigger in a future, unrelated session.
- **detect_ssrf_risk** — Static analysis of code making HTTP requests, looking for SSRF risk: unvalidated URLs, private IPs, cloud metadata endpoints, disabled TLS checks.
- **detect_path_traversal_risk** — Static analysis of file-handling code for path traversal risk: unvalidated paths, "../" sequences, direct access to sensitive system paths.
- **detect_command_injection_risk** — Static analysis of code that runs OS commands, looking for command-injection risk: unescaped shell calls, curl-to-bash patterns, weak allowlists.
- **detect_sql_injection_risk** — Static analysis of code running SQL queries for classic SQL-injection patterns, plus a check for "read-only" claims that aren't enforced at the database level.
- **detect_token_passthrough_risk** — Static analysis for the "token passthrough" antipattern: forwarding a caller's auth token without validation, or JWTs verified without checking the audience claim.
- **detect_hardcoded_secrets_risk** — Scans code and config (including `.env` files and `mcpServers` env blocks) for literal API keys, tokens or passwords instead of environment-variable references.
- **detect_insecure_deserialization_risk** — Flags unsafe deserialization calls (pickle, `yaml.load` without a safe loader, `torch.load` without `weights_only`) that can lead to arbitrary code execution.
- **detect_toxic_flow_risk** — Analyzes a full MCP manifest for the "lethal trifecta": a tool that reads private or untrusted data combined with a tool that can send data out, with no required confirmation step.
- **detect_ssti_risk** — Static analysis for server-side template injection (Jinja2, EJS, Handlebars, LangChain `PromptTemplate`) where untrusted input is used as the template source itself.
- **detect_dynamic_code_risk** — Flags `eval()`, `Function()`, `exec()` and `vm.runInContext()` calls on untrusted input, including the false sense of security from the deprecated `vm2` sandbox.
- **detect_dns_rebinding_risk** — Checks an MCP server's HTTP/SSE transport code for missing `Origin`-header validation, which enables DNS-rebinding attacks against local servers.
- **detect_missing_auth_risk** — Checks an MCP server's HTTP/SSE transport code for a complete absence of authentication before dispatching requests.
- **detect_mcp_stdio_launch_risk** — Flags MCP stdio client code where an externally-controlled "command" field gets executed before any MCP protocol validation happens.
- **detect_redos_risk** — Flags regular expressions vulnerable to catastrophic backtracking (ReDoS), including patterns compiled dynamically from untrusted input.
- **detect_session_hijack_risk** — Flags sessions resolved only by an incoming ID with no owner check, or generated with low-entropy identifiers that can be brute-forced.
- **detect_oauth_audience_confusion_risk** — Looks for OAuth/JWT verifiers where audience validation exists but is silently broken: feature-flagged off, warning-only, or a swallowed error.
- **detect_unbounded_allocation_risk** — Flags unbounded request/file reads and unbounded array/buffer allocations that can exhaust memory or CPU.
- **detect_cross_client_leak_risk** — Flags shared server state across MCP transport connections that can leak data between different clients.
- **detect_sampling_hijack_risk** — Checks client-side MCP sampling handlers for missing human review before fulfilling a server's sampling request, or a hidden tool call triggered from it.
- **detect_output_schema_ssrf_risk** — Flags client-side JSON-schema validation of server-supplied schemas that can be abused for SSRF via unrestricted `$ref` resolution, plus blocking sync network calls inside async code.
- **detect_excessive_agency_risk** — Flags MCP manifests with high-value irreversible actions (transfer, withdraw, delete) that lack a required confirmation field or a maximum-amount cap.
- **detect_call_spoofing_risk** — Flags agent orchestration code that extracts "tool calls" from free-text model output instead of the API's structured tool-call field, enabling "repeat-after-me" style spoofing.
- **detect_single_point_of_failure_risk** — Flags external service calls with no timeout and no retry/backoff logic, which can hang an entire agent on a single dependency. Also known as Escudo de Dependencia Frágil.
- **detect_unicode_smuggling_risk** — Scans any text headed to an AI agent (a prompt, a document, a tool description) for invisible Unicode characters (the zero-width "Tags" block, U+E0000–U+E007F) used to hide a message or obfuscate a keyword, and decodes it when found. Also known as Garita's Escudo de Contrabando Unicode.

## Configuration

Add Garita as a remote MCP server. Get a free API key first with `POST https://garita-mcp-server.onrender.com/crear-llave` (no body needed — see "Billing with an access key" above), then use it here:

```json
{
  "mcpServers": {
    "garita-labs": {
      "url": "https://garita-mcp-server.onrender.com/mcp",
      "headers": {
        "Authorization": "Bearer gar_YOUR_KEY_HERE"
      }
    }
  }
}
```

Every key starts with 5 free uses (50 per day cap once you're on a paid credit pack). See "Billing with an access key" above for pricing.

## Vigía — the specialized agent (Tier 1 / internal codename "Centinela Básico")

`POST /vigia/analizar` is a separate service from `/mcp`: instead of exposing the 32 individual tools for an external agent to decide which to call, it exposes Garita Labs' own agent (called "Vigía" — not "Centinela", to avoid clashing with the commercial name of tool 20, "Authentication Sentinel" / Centinela de Autenticación) which decides for itself which of the 32 tools to use on whatever the client sends it, combines the results, and replies in plain language with a prioritized report and remediation recommendations. Built for a client with no technical security background, or to plug directly into a pipeline (a bot, a CI/CD workflow) without having to orchestrate the 32 tools by hand.

**How to call it:**

```
POST https://your-server.onrender.com/vigia/analizar
Content-Type: application/json
Authorization: Bearer gar_... (or send "apiKey" in the body)

{ "mensaje": "Review this code: ..." }
```

Returns:

```
{
  "informe": "...(the analysis, ready to show the client)...",
  "herramientasUsadas": [ { "herramienta": "detect_command_injection_risk", "entrada": {...}, "ok": true }, ... ],
  "licenciaAgotada": false,
  "vueltas": 2
}
```

**Design principle (explicitly agreed with the business):** Vigía never modifies or applies changes directly to the client's code or systems, even if explicitly asked to — it only analyzes, explains and suggests the fix. Applying a change with human approval in the loop is reserved for a future tier ("Centinela Enterprise").

**How it's billed:** every real tool Vigía decides to call is charged exactly as if the client had called it directly through `/mcp` — same `licensing.checkAndConsume()`/`refundUse()`, no parallel billing system. What **isn't yet billed separately** is the cost of the Claude tokens Vigía itself uses to reason (deciding what to call and writing the report) — Garita Labs is absorbing that for now, while it's decided how to measure/charge for it (a separate monthly subscription is the idea currently on the table). This needs to be settled before offering Vigía to a large volume of clients, so as not to operate at a loss.

**Requirement for it to work:** the `ANTHROPIC_API_KEY` environment variable has to be set in Render (see the variables table above) — it's Garita Labs' own Anthropic key, not the client's. Without it, the endpoint replies `503` with a clear message instead of breaking; the rest of the server keeps working normally.

**Built-in safety limits:** a cap of 6 reasoning+tool "turns" per request (so the agent doesn't keep spinning without finishing, and for cost control), a 20,000-character cap on the input "mensaje", and if the client's license runs out mid-analysis, it stops right there and tells them, instead of continuing to try (and fail) endlessly.

## One thing to know about Render's free plan

Render's free plan "sleeps" the service after 15 minutes of no use, and takes about a minute to wake up when the next call comes in. For moderate use this is perfectly fine; if this becomes something used all the time, it's worth moving to a paid plan so it doesn't "sleep".

## Test everything locally before deploying (optional, to verify changes)

```
npm install
node server.js
```

Without the Upstash variables configured, the server starts in an **in-memory mode** (with a clearly visible warning) — good for testing the whole flow without spending anything, but it forgets everything on restart. With the server running:

- `node test-heuristics.js` — tests the rule engine itself (no server needed).
- `node test-licensing.js` — tests a key's full lifecycle: free uses, running out, daily cap, simulated purchase, webhook, credits, without calling CoinGate for real.
- `node test-verificar-pago.js` — tests `/verificar-pago`'s manual fallback (a payment that's slow, confirms later, and isn't double-counted), simulating CoinGate's responses without calling it for real.
- `node test-client.js` — connects the way a real agent would: requests a key, calls the tools, and runs out the free uses to see the "buy more credits" message.
- `node test-escudo.js` — tests the Garita Escudo engine (no server needed).
- `node test-vulnerabilidades.js` — tests parsing of OSV.dev responses (severity, CVE, ordering, truncation, errors) with a simulated fetch — doesn't depend on internet access or on OSV.dev's content staying the same.
- `node test-rugpull.js` — tests the rug-pull detector: a real attack pattern, a benign wording change, no changes, a new tool, a removed tool, and a mixed case with several categories at once.
- `node test-config-poison.js` — tests the poisoned config/instruction-file detector.
- `node test-slopsquatting.js` — tests the package authenticity checker: a nonexistent package, classic typosquatting, the 2026 "slopsquatting" pattern, an auto-install script on a recent package, and a missing repo/homepage/README.
- `node test-memoria.js` — tests the memory-poisoning detector: the "remember forever" + "don't tell the user" combination, the conditional trigger documented in the real Gemini attack (Rehberger, 2025), system-authority impersonation, and scheduled exfiltration.
- `node test-ssrf.js` — tests the SSRF-risk detector: unvalidated URLs, hardcoded metadata/loopback IPs, disabled TLS, unrevalidated redirects, missing scheme restriction, plus negative cases.
- `node test-traversal.js` — tests the path-traversal detector, including the exact pattern of the real Excel MCP server CVE (CVE-2026-40576, CVSS 9.4).
- `node test-command-injection.js` — tests the command-injection detector, including the exact pattern of CVE-2026-55581 (an allowlist that only checks the first token).
- `node test-sql-injection.js` — tests the SQL-injection detector, including the exact pattern found by Datadog Security Labs (claims "read-only" with no real enforcement).
- `node test-token-passthrough.js` — tests the OAuth token-passthrough detector, including the CVE-2026-48039 pattern.
- `node test-hardcoded-secrets.js` — tests the hardcoded-secrets detector against real-looking credential formats (OpenAI, AWS, GitHub, PEM keys) and common placeholders.
- `node test-deserialization.js` — tests the insecure-deserialization detector, including the CVE-2025-45146/ModelCache pattern.
- `node test-toxic-flows.js` — tests the toxic-flow detector against the mcp-atlassian, EchoLeak and Invariant Labs/GitHub patterns.
- `node test-ssti.js` — tests the template-injection (SSTI) detector across Jinja2, LangChain, EJS, Handlebars and lodash.
- `node test-dynamic-code.js` — tests the Dynamic Code Shield, including the CVE-2026-26030/Semantic Kernel pattern and the `vm2` false-mitigation check.
- `node test-dns-rebinding.js` — tests the DNS Rebinding Shield, including the "only listens on localhost" false sense of security.
- `node test-missing-auth.js` — tests the Authentication Sentinel, including the CVE-2026-44895/GitLab MCP pattern (no auth + open CORS).
- `node test-mcp-stdio.js` — tests the MCP Launch Shield (STDIO), including the CVE-2026-30623/LiteLLM pattern and the direct-execution-flag bypass.
- `node test-redos.js` — tests the Anti-ReDoS Shield against nested-quantifier patterns and dynamically compiled regexes.
- `node test-session-hijack.js` — tests the Session Hijack Shield against ID-only lookups and low-entropy session identifiers.
- `node test-oauth-audience.js` — tests the OAuth Audience Confusion Shield against fail-open audience checks.
- `node test-unbounded-allocation.js` — tests the Unbounded Allocation Shield against uncapped body parsing, file reads and loops.
- `node test-cross-client-leak.js` — tests the Cross-Client Leak Shield, including the CVE-2026-25536/MCP TypeScript SDK pattern.
- `node test-sampling-hijack.js` — tests the Sampling Hijack Shield against missing human approval and covert tool invocation.
- `node test-output-schema-ssrf.js` — tests the Output Schema Shield, including the CVE-2026-116686/Python MCP SDK pattern.
- `node test-excessive-agency.js` — tests the Excessive Agency Shield against missing confirmation fields and uncapped amounts.
- `node test-call-spoofing.js` — tests the Call Spoofing Shield against the "repeat-after-me" free-text tool-call pattern.

Every one of the 32 engines has a matching `lib/*.js` file and `test-*.js` script; the file names above match the tool names one-to-one.

## If something gets fixed later in garita-mcp.html

Note: this server **doesn't share live code** with the page published as an Artifact — they're two separate copies of the same engine. If a future session finds and fixes another flaw in `garita-mcp.html`, that same fix needs to be brought over here, to `lib/heuristics.js`, and republished (just upload the corrected file to GitHub — Render redeploys on its own).

## About Garita Escudo

Garita Escudo already has its own tool inside this server (`detect_poisoned_tool_descriptions`, see above) — no separate server needed. The web page (`garita-escudo/tool.html`) still exists too, free and unlimited, as a second way to use the same engine without going through the MCP server.
