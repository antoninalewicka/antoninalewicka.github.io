---
title: "I scanned 16,735 GitHub repos for MCP config mistakes"
description: "Unpinned package runners in 39.9% of repos, 629 leaked secrets across 470 repos and what the dataset taught me while building mcplint v1.3.0."
publishDate: "31 Dec 2026"
tags: ["mcp", "security", "ai", "devsecops"]
draft: true
---

Last week I wrote about [why MCP config files are effectively executable code](/posts/mcp-json-is-executable-code/). To see how common those issues actually are, I pulled 19,964 config files (44,370 server entries) from 16,735 public GitHub repos and ran [mcplint](https://github.com/antoninalewicka/mcplint) on them.

The short version: 39.9% of repos run unpinned package runners like `npx` or `uvx`, and 470 repos (2.81%) have hardcoded API keys or tokens committed directly in their MCP config files. Unpinned Docker images, `--no-sandbox` flags and sensitive host mounts showed up too, just less often.

The scan also surfaced a lot of false positives in `mcplint` itself. I fixed those and added a few rules based on the dataset, so the numbers below are from `mcplint` `v1.3.0` (17 rules).

---

## How the dataset was built

I collected the files on 29 December 2026 and scanned them offline with [mcplint](https://github.com/antoninalewicka/mcplint) `v1.3.0` (all 17 rules, `-fail-on never`).

Because GitHub's search API caps results at 1,000 per query, I gathered repos in two ways. For active public repos with 500+ stars, I queried them in star-range slices via GraphQL and checked the four config paths directly at `HEAD`. To cover smaller repos too, I searched GitHub Code Search for `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json` and root `mcp.json`. I split the queries into 14 file-size ranges (`size:30..120` up to `size:>15000`) and fetched the matching files at `HEAD`.

From there I dropped forks, archived repos, intentionally vulnerable test repos and any JSON file without `"mcpServers"` or `"servers"`. That left 16,735 repos and 19,964 files. Because the most popular file-size buckets still hit GitHub's 1,000-result cap, this is a large public sample rather than every MCP config on GitHub.

Below I link to specific repos for non-secret issues, but for leaked credentials (`MCP003` and `MCP011`) I omitted both repo names and secret values.

---

## What the MCP config ecosystem looks like

![MCP ecosystem snapshot across 19,964 files and 44,370 server entries](/images/posts/scanning-16000-repos-for-mcp-config-issues/mcp-ecosystem-snapshot.svg)

Nearly 70% of the 44,370 server entries run as local OS subprocesses (`stdio`), 27.8% use HTTP or Streamable HTTP and only 2.1% still use legacy SSE. Among local runners, `npx` (14,897) is bigger than `node` (2,618), `uvx` (2,412), `docker` (1,295), `python`/`python3` (1,279) and `bunx` (422) put together.

Looking at the top packages, most people are using project-level MCP configs for frontend and docs workflows: browser automation (`@playwright/mcp` with 1,976 entries and `chrome-devtools-mcp` with 647), live library docs (`@upstash/context7-mcp`, 1,251), UI components (`shadcn`, 642) and local file access (`@modelcontextprotocol/server-filesystem`, 686).

In `env` and `headers` blocks, hardcoded literal strings (12,158) show up more often than `${ENV_VAR}` references (6,218) and VS Code `${input:...}` prompts (3,020) combined.

---

## Security findings across 16,735 repositories

Across all 16,735 repos, `mcplint` reported 25,523 findings (18,152 errors, 2,659 warnings and 4,712 info) and all 17 rules triggered at least once. 43.7% of repos (7,310) had at least one `error` and 50.9% (8,519) had an `error` or `warning`.

![Top 5 MCP config security findings across 16,735 GitHub repositories](/images/posts/scanning-16000-repos-for-mcp-config-issues/mcp-findings-by-rule.svg)

| Rule | What it checks | Severity | Findings | Repos | % |
| --- | --- | --- | ---: | ---: | ---: |
| `MCP001` | Unpinned package runner (`npx`, `uvx`, `bunx`, ...) | `error` | 16,167 | 6,672 | 39.9% |
| `MCP008` | Remote `https://` without auth headers | `info` | 4,712 | 2,344 | 14.0% |
| `MCP017` | Relative or repo-local executable (`./...`, `${workspaceFolder}`) | `warning` | 1,398 | 947 | 5.7% |
| `MCP003` | Hardcoded secret in `env`, `headers` or CLI `args` | `error` | 931 | 678 | 4.1% |
| `MCP009` | Shell wrapper or inline exec (`sh -c`, `cmd /c`, `node -e`) | `warning` | 1,127 | 615 | 3.7% |
| `MCP002` | Unpinned Docker or Podman image | `error` | 735 | 554 | 3.3% |
| `MCP011` | Credentials in URL (61 remote, 125 local) | `error` / `warning` | 186 | 157 | 0.9% |
| `MCP004` | Plaintext `http://` remote URL | `error` | 108 | 83 | 0.5% |
| `MCP007` | Dangerous flags (`--no-sandbox`) | `error` | 54 | 43 | 0.3% |
| `MCP012` | Sensitive container mount or disabled isolation | `error` | 48 | 32 | 0.2% |
| `MCP010` | `NODE_TLS_REJECT_UNAUTHORIZED=0` | `error` | 32 | 22 | 0.1% |
| `MCP006` | Overly broad filesystem path (`/`, `C:\`, `${HOME}`) | `error` | 11 | 10 | 0.1% |
| `MCP015` | Wildcard bind (`0.0.0.0`) | `warning` | 8 | 8 | 0.05% |
| `MCP014` | Insecure `mcp-remote` (`--allow-http` or `http://`) | `error` | 3 | 3 | 0.02% |
| `MCP005` | Cloud metadata endpoint | `error` | 1 | 1 | 0.01% |
| `MCP013` | Download-and-execute or obfuscated command | `error` | 1 | 1 | 0.01% |
| `MCP016` | Wildcard `"*"` in `alwaysAllow` / `autoApprove` | `warning` | 1 | 1 | 0.01% |

After a closer look, 629 of the `MCP003` findings (470 repos, 2.81%) and 48 of the remote `MCP011` findings (37 repos, 0.22%) looked like real credentials.

### 1. Almost nobody pins `npx`, `uvx` or Docker versions

Unpinned package runners (`MCP001`) showed up in 39.9% of repos (6,672 repos, 16,167 server entries), including plenty of well-known projects:

- [`warpdotdev/warp`](https://github.com/warpdotdev/warp/blob/1ee63fe1878495b0a28875e95e1531d5cbb349a5/.mcp.json) — `@modelcontextprotocol/server-github` via `npx`
- [`dotnet/aspnetcore`](https://github.com/dotnet/aspnetcore/blob/d2747c28fe99ff86b0e47062081ec94af8aca584/.vscode/mcp.json) — `@playwright/mcp@latest` via `npx`
- [`twentyhq/twenty`](https://github.com/twentyhq/twenty/blob/fdb69a17883465d69e9a08f30b02599912a97480/.mcp.json) — `@playwright/mcp@latest` and `@upstash/context7-mcp` via `npx`
- [`mozilla/pdf.js`](https://github.com/mozilla/pdf.js/blob/3bba5bd731de1f1a09692e3ed7e6ad40a08a6338/.mcp.json) — `@padenot/firefox-devtools-mcp` via `npx`
- [`juanfont/headscale`](https://github.com/juanfont/headscale/blob/69349bdcd3f301592a8c364491109876859ac257/.mcp.json) — five unpinned packages across `npx` (`@upstash/context7-mcp`, `@modelcontextprotocol/server-sequential-thinking`, `@steipete/claude-code-mcp@latest`, `@cyanheads/git-mcp-server`) and `uvx` (`mcp-nixos`)

It is easy to see why: most MCP server READMEs give you `npx -y @org/pkg` or `pkg@latest` as the copy-paste snippet, so that is what lands in `.mcp.json`.

Docker configs look the same (`MCP002`, 3.3% / 554 repos), with unpinned `ghcr.io/github/github-mcp-server`, `hashicorp/terraform-mcp-server` and `mcp/*` images making up most of the hits. Even [`safedep/vet`](https://github.com/safedep/vet/blob/743f5058b4237dbe100687404451ce8c1aa8c4dc/.cursor/mcp.json) runs a dependency-pinning MCP server from `ghcr.io/safedep/pinner-mcp:latest`.

### 2. 470 public repos (2.81%) leaked high-confidence credentials

`MCP003` flagged 678 repos (4.1%) across `env`, `headers` and CLI `args`. After checking the flagged values by key prefix and entropy, 470 repos (2.81%) had 629 likely real credentials (527 in `env`/`headers` and 102 in CLI `args` flags like `--access-token`, `--api-key`, `--figma-api-key` and `--header Authorization`):

![371 leaked keys matching known provider prefixes across public MCP configs](/images/posts/scanning-16000-repos-for-mcp-config-issues/mcp-leaked-providers.svg)

- 371 keys matching known provider prefixes, led by Supabase PATs (`sbp_...`, 106), Context7 (`ctx7sk-...`, 66), OpenAI/Anthropic/OpenRouter (`sk-...`, 40), JWTs (`eyJ...`, 34), GitHub PATs (`ghp_...` / `github_pat_...`, 25), Google/Gemini (`AIza...`, 21), Firecrawl (`fc-...`, 20), Brave Search (`BSA...`, 13) and Figma (`figd_...`, 11), plus smaller counts for Tavily, Perplexity, Render, Stripe, Notion, Slack, Hugging Face, Resend and Atlassian.
- 258 long random-looking tokens (20+ high-entropy characters or 32+ hex characters) in `Authorization` headers, API key env vars and CLI flags.

Another 82 repos had UUIDs or custom tokens that could be either real keys or dummy values. Outside of `MCP003`, 37 repos (0.22%) put credentials straight into remote URLs (`MCP011`): 33 `https://` URLs with API keys in the query string and 15 remote `postgresql://` connection strings.

Most of these came from small `0–9` star repos, though 7 repos with over 100 stars (up to 1,258) leaked credentials too. A pre-commit secret scanner (`gitleaks`, `TruffleHog`, `mcplint`) or GitHub Push Protection would have blocked most of them before they hit GitHub.

### 3. Other misconfigurations

A few other patterns came up in smaller numbers, each with its own risk:

- **Repo-local executables (`MCP017`, 947 repos / 5.7%):** Configs pointing at relative paths like `./gradlew` ([`team-spotube/spotube`](https://github.com/team-spotube/spotube/blob/4f6b0c433c02f4423675760f90a76acf75ff488b/.mcp.json)), `./dist/mcp-server.js` ([`eyaltoledano/claude-task-master`](https://github.com/eyaltoledano/claude-task-master/blob/c0c98d367c55296bfe69e65680625b6db437af02/.cursor/mcp.json)), `./target/debug/rerun-mcp` ([`rerun-io/rerun`](https://github.com/rerun-io/rerun/blob/aaa8494f2793ff33781f125dd3da18b0ffa275e4/.mcp.json)) or `../../build/cli.js` ([`getsentry/MobileBuildMCP`](https://github.com/getsentry/MobileBuildMCP/blob/2998ac77ebbca59544e88a27f34bfb830db9d924/.mcp.json)). In monorepos this is often intentional for local dev (hence `warning` instead of `error`), but it means opening an untrusted repo or checking out an external PR executes code straight from that branch.
- **Shell wrappers and inline code (`MCP009`, 615 repos):** Mostly Windows `cmd /c` workarounds for `npx`, `bash -c` / `sh -c` wrappers or inline flags like `node -e` and `python -c`, as in [`twentyhq/twenty`](https://github.com/twentyhq/twenty/blob/fdb69a17883465d69e9a08f30b02599912a97480/.mcp.json), [`cloudflare/workerd`](https://github.com/cloudflare/workerd/blob/d414dccaea47e4ce00b4e9019739efab0c1120f6/.mcp.json) and [`bitwarden/android`](https://github.com/bitwarden/android/blob/5065b15ffa0c37449df73ac6adfdb500c322c602/.mcp.json). Wrapping commands in a shell makes configs harder to review and opens the door to shell metacharacter injection or hiding extra commands inside a single string.
- **Plaintext `http://` endpoints (`MCP004`, 83 repos; `MCP014`, 3 repos):** Everything from `0.0.0.0` dev servers and LAN/Tailscale IPs to public or corporate `http://` URLs, plus 3 repos passing `--allow-http` or `http://` into `mcp-remote`. Without TLS, any token or tool payload sent to the server goes over the network in cleartext and can be intercepted or modified in transit.
- **Disabled browser sandboxes (`MCP007`, 43 repos):** Almost every hit was `@playwright/mcp` running with `--no-sandbox`, including [`twentyhq/twenty`](https://github.com/twentyhq/twenty/blob/fdb69a17883465d69e9a08f30b02599912a97480/.mcp.json). That removes Chromium's main OS-level isolation layer when an agent visits untrusted web pages.
- **Weak container isolation (`MCP012`, 32 repos):** Mounting `/var/run/docker.sock`, `~/.aws` or `~/.kube/config` into the MCP container, or running with `--cap-add=SYS_PTRACE`, `--security-opt=seccomp=unconfined` and `--network=host` (e.g. [`macro-inc/macro`](https://github.com/macro-inc/macro/blob/2d86135ba261d804377744ce93f55b950b24a2a0/.mcp.json)). That largely defeats the point of running the server in Docker, since it can read host credentials or start new containers as root.
- **Disabled TLS verification (`MCP010`, 22 repos):** `NODE_TLS_REJECT_UNAUTHORIZED=0` committed in `env` blocks, including [`argoproj-labs/mcp-for-argocd`](https://github.com/argoproj-labs/mcp-for-argocd/blob/7b5b53c3f0bb73a9b1f68cd584372261f96f0869/.cursor/mcp.json) and several local CMS setups. Usually added as a quick fix for self-signed dev certs, it turns off certificate checks for every HTTPS request that server makes.
- **Overly broad access (`MCP006`, `MCP015`, `MCP016`):** 10 repos gave filesystem MCP servers access to `/`, `C:\`, `D:\`, `/home` or `${HOME}` (letting the server read or modify files well outside the project), 8 bound local servers to `0.0.0.0` (exposing an unauthenticated MCP endpoint to the local network) and 1 set `"*"` in `alwaysAllow` (auto-approving every tool call without asking the user).

---

## Do popular repositories do better?

Since most repos in the dataset are tiny, I split the error rate by star count. Bigger projects do better, but over a third of `5,000+` star repos still had an `error`:

| Star bucket | Repos | With `error` | % Error |
| --- | ---: | ---: | ---: |
| `5,000+` | 196 | 74 | 37.8% |
| `1,000–4,999` | 342 | 103 | 30.1% |
| `500–999` | 275 | 70 | 25.5% |
| `100–499` | 381 | 138 | 36.2% |
| `10–99` | 1,628 | 582 | 35.7% |
| `0–9` | 13,913 | 6,343 | 45.6% |

---

## How the first pass shaped `mcplint` `v1.3.0`

My first pass on this dataset used an older 13-rule build and hit way more false positives than I expected. That led to three changes in `mcplint v1.3.0`:

### 1. Placeholder noise in `MCP003` (`2,062` → `813`)

In that first run, `MCP003` fired 2,062 times across 899 repos. Only 527 of those (401 repos) looked like real credentials — the other 1,372 (66.5%) were false positives, mostly from starter templates and local configs:

![Auditing 2,062 raw MCP003 secret alerts: 1,249 false positives eliminated in v1.3.0 vs 527 verified real secrets](/images/posts/scanning-16000-repos-for-mcp-config-issues/mcp003-fp-breakdown.svg)

Over 900 of the false positives were copied templates (a lot of them from `claude-task-master`) with placeholders like `YOUR_*`, `REPLACE_WITH_*`, `MY_TOKEN` or `sk-...`. Another 282 were short strings or template syntax like `<TOKEN>`, `{{secret}}` and `[KEY]`. On top of that, the rule was flagging `xxxxxxx` masks, config keys like `MAX_TOKENS`, `.json`/`.pem` paths (`GOOGLE_APPLICATION_CREDENTIALS`) and auth class names like `AzureCliCredential`.

In `v1.3.0`, I updated the placeholder, file-path and entropy checks. That cut 1,249 of those 2,062 alerts (60.6%) without dropping any of the 527 verified secrets.

### 2. Local dev defaults vs remote credentials in `MCP011` (`229` errors → `61`)

`MCP011` had a similar problem. It raised 229 `error` findings across 194 repos, but most of them were not real leaks: 118 were local or Docker database URIs (`localhost`, `127.0.0.1`, `host.docker.internal`, `postgres`) and 44 were placeholders. Only 48 across 37 repos looked like real remote credentials (33 `https://` API keys in query strings and 15 remote PostgreSQL URIs), plus 19 ambiguous ones.

In `v1.3.0`, `MCP011` skips placeholder URLs and downgrades local/dev database URIs to `warning` (125 findings). That dropped `MCP011` errors by 73.4%, down to 61 across 50 repos.

### 3. OAuth 2.1 and public docs servers in `MCP008` (`9,077` warnings → `4,712` info)

`MCP008` flags remote `https://` URLs without static `headers`. Before `v1.3.0`, it was a `warning` and fired 9,077 times across 4,775 repos. Almost half of those were OAuth 2.1 servers like `api.githubcopilot.com` (1,021), `mcp.supabase.com` (666), `mcp.sentry.dev` (295) and `mcp.figma.com` (280), where the editor handles auth on its own. Many of them were OAuth 2.1 servers like `api.githubcopilot.com` (1,021), `mcp.supabase.com` (666), `mcp.sentry.dev` (295) and `mcp.figma.com` (280), where the editor handles auth on its own. Others were public docs servers like `mcp.context7.com` (636), `learn.microsoft.com` (455) and `docs.mcp.cloudflare.com` (138).

For `v1.3.0`, I lowered `MCP008` to `info` and added an allowlist for known OAuth 2.1 and public docs hosts. That cut `MCP008` findings by 48.1%, so it mostly flags custom or internal endpoints now.

---

## Limitations

This only covers public GitHub repos and committed project configs. It misses private repos and local user configs (`~/.claude.json`, `~/.cursor/mcp.json`, `claude_desktop_config.json`), where people usually keep their real tokens.

83.1% of the repos have `0–9` stars, since most larger projects do not commit MCP configs (yet?). And `mcplint` only checks static JSON files, so it will not catch runtime issues like tool poisoning, prompt injection or overly broad OAuth scopes.

Looking through the files, I also saw 316 `.vscode/mcp.json` configs asking for tokens, keys or passwords in `inputs` without `"password": true`, so VS Code shows what you type in plaintext. `mcplint` does not check for that yet, though I plan to add it.

---

## Takeaways

If you keep `.mcp.json`, `.vscode/mcp.json` or `.cursor/mcp.json` in Git, a few basic habits avoid most of what showed up here:

- Pin package and Docker versions instead of using `@latest` or unpinned `npx`/`uvx`/`bunx` commands.
- Keep secrets out of `env`, `headers`, `args` and URLs — use `${ENV_VAR}` or editor `${input:...}` prompts (with `"password": true`).
- Check MCP configs in pre-commit or CI with [mcplint](https://github.com/antoninalewicka/mcplint), `gitleaks` or whatever scanner you already run.