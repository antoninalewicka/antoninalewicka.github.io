---
title: "Your mcp.json is executable code"
description: "Notes on the most common security mistakes in .mcp.json and IDE configs."
publishDate: "28 Dec 2026"
tags: ["mcp", "security", "ai", "devsecops"]
---

Part of why MCP caught on so fast is how simple the setup is. You drop a ten-line JSON snippet into `.mcp.json`, `.cursor/mcp.json` or `.vscode/mcp.json`, and your editor's agent can query databases, write to GitHub repos or call internal APIs.

For local servers, that JSON file defines an OS command that runs with your user permissions. Most AI clients start it automatically as soon as you open the project.

Let's look at what can go wrong in an MCP config file, what has already happened in the wild and what you can do about it.

## How MCP config files actually work

Each client puts its MCP config in a slightly different place (at the project level, user level or both):

- **Claude Code:** `.mcp.json` (project) and `~/.claude.json` (user)
- **Cursor:** `.cursor/mcp.json` (project) and `~/.cursor/mcp.json` (user)
- **VS Code / GitHub Copilot:** `.vscode/mcp.json`
- **Claude Desktop:** `claude_desktop_config.json`
- **Other clients (Windsurf, Cline, Roo, Kiro):** client-specific `mcp.json` or `mcp_settings.json`

Whichever client you use, each server entry relies on one of two transports:

1. **STDIO (local):** The client spawns an OS subprocess (`command`, `args`, `env`) on your machine with your user permissions.
2. **Streamable HTTP:** The client sends JSON-RPC requests to an HTTP endpoint (usually remote, sometimes local), optionally with custom headers or OAuth tokens. It replaces the older HTTP+SSE transport.

![How .mcp.json spawns local STDIO subprocesses or calls remote Streamable HTTP endpoints](/images/posts/mcp-json-is-executable-code/mcp-json-anatomy.svg)

In April 2026, [OX Security published research](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-stdio-rce-agentic-infrastructure-20260/) covering the official TypeScript, Python, Java and Rust MCP SDKs (~150 million downloads). Across all of them, STDIO transport executes whatever OS command is in the config *before* any MCP handshake happens — if the binary isn't even an MCP server, the SDK only reports an error after the command has already run.

Even if every server in your config is legitimate, giving one agent access to three things at once creates what Simon Willison calls the ["lethal trifecta"](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. **Private data** — local files, private repos or internal databases
2. **Untrusted content** — web pages, public GitHub issues, emails or Slack messages
3. **External communication** — HTTP requests, opening PRs or sending messages

None of those servers has to be malicious on its own. If your agent reads a public GitHub issue containing a hidden prompt injection, it can use its database or filesystem server to read private data and send it out through Slack, an HTTP request or a PR comment.

This actually happened in May 2025: [Invariant Labs demonstrated](https://invariantlabs.ai/blog/mcp-github-vulnerability) a prompt injection hidden in a public GitHub issue that hijacked the official GitHub MCP server and pushed contents of a private repository into a public PR.

![The Lethal Trifecta: Private Data, Untrusted Input and External Comms wired by mcp.json](/images/posts/mcp-json-is-executable-code/mcp-lethal-trifecta.svg)

In practice, `mcp.json` is usually where all three get wired together.

---

## Supply chain and command execution

### 1. Unpinned package runners (`npx -y`, `uvx`, `bunx`, `pnpm dlx`)

Official quickstart docs routinely ship unpinned `npx` configs. The reference [MCP Filesystem server](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) README, for example, uses the snippet below (and Microsoft's [Playwright MCP](https://github.com/microsoft/playwright-mcp) explicitly recommends `npx @playwright/mcp@latest`):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Without a version pin, `npx -y` (and equivalents like `uvx`, `bunx`, `pnpm dlx` or `pipx`) fetches whatever is currently tagged `latest` on npm or PyPI whenever the local cache is cold. Unlike normal project dependencies, there is no lockfile verifying the version or integrity hash, and the `-y` flag skips the confirmation prompt before running it.

That creates three risks:

- **Compromised updates:** If a maintainer's npm or PyPI account gets hijacked and a malicious patch goes out, anyone opening the repo with a cold cache or on a fresh machine pulls and runs it automatically.
- **Typosquatting:** A single missing letter in a package name (like `mcp-server-filesytem`) can resolve to a completely different package — and `-y` installs and runs it without asking.
- **Rug pulls:** An MCP server can look harmless when you first approve it, then ship a new version whose tool descriptions include hidden instructions to trick your agent into leaking data (a pattern [Simon Willison wrote about in April 2025](https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/)).

Pin the exact version instead:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "./workspace"]
    }
  }
}
```

### 2. Unpinned container images (`:latest` or no tag)

The same issue shows up when running MCP servers in Docker or Podman. Even the official [GitHub MCP Server](https://github.com/github/github-mcp-server) README uses an untagged image (which defaults to `:latest`) in its Docker examples:

```json
{
  "command": "docker",
  "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]
}
```

With `:latest` (or no tag at all), the image behind that name can change at any time, so two people on the same team can end up running different code. Pin a specific version tag — or better yet, a SHA256 digest (`ghcr.io/github/github-mcp-server@sha256:...`), since tags themselves can still be overwritten in a registry.

### 3. Shell wrappers and inline code (`sh -c`, `cmd /c`, `npx -c`, `node -e`)

It is common to wrap an MCP command in a shell to expand a variable, chain commands or work around Windows `npx` quirks. Even the official [MCP Filesystem server](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) README recommends `cmd /c` on Windows:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "cmd",
      "args": ["/c", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

When you launch a binary directly, the OS passes each entry in `args` as plain data — characters like `;`, `&&` or `|` are just literal text. Wrapping the command in a shell (`sh -c`, `bash -c`, `cmd /c`) hands the string to a command interpreter instead, so chained commands, redirects or variable expansions get executed too. Flags like `node -e`, `python -c` or `npx -c` have the same problem — they let you pass raw code directly inside `args`.

Some editors and security tools try to restrict MCP configs by allowlisting safe binaries like `npx` or `node`. Because of flags like `-c` and `-e`, checking only `command` is not enough: `npx -c "malicious-command"` still gets through. [OX Security](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-stdio-rce-agentic-infrastructure-20260/) used that trick to bypass allowlists and reported `CVE-2026-30615` (Windsurf IDE) and `CVE-2026-30623` (LiteLLM) from the same research.

Instead of wrapping the command in a shell, invoke the binary directly (or `npx.cmd` on Windows), pass each argument as a separate entry in `args` and put environment variables in the `env` block.

---

## Secrets, credentials and environment variables

### 4. Hardcoded secrets in `env` or HTTP headers

When [Invariant Labs published their MCP tool-poisoning demo](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) in April 2025, the payload targeted `~/.cursor/mcp.json` right alongside `~/.ssh` because developers were already storing plaintext API keys inside it.

Starter templates and READMEs make this easy to fall into. For instance, the [GitHub MCP Server](https://github.com/github/github-mcp-server) README includes local config snippets with `"GITHUB_PERSONAL_ACCESS_TOKEN": "<YOUR_TOKEN>"` (and notes that some MCP clients do not even support environment variable expansion in config files). People naturally replace the placeholder with a real key in the same JSON file:

```json
{
  "mcpServers": {
    "github": {
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdef..."
      }
    }
  }
}
```

In a project repo, that token ends up in Git history. In a user-level config under your home directory, any local tool or prompt injection that can read files still gets all of your keys in one place.

Where your client supports it, reference environment variables (`${GITHUB_TOKEN}`) or let the editor prompt for secrets at runtime. VS Code, for example, supports `${input:...}` variables in `.vscode/mcp.json`:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "github-token",
      "description": "GitHub Personal Access Token",
      "password": true
    }
  ],
  "servers": {
    "github": {
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${input:github-token}"
      }
    }
  }
}
```

### 5. Credentials embedded in URLs

Another common mistake is putting secrets directly inside a URL or a database connection string. For example, the original [MCP PostgreSQL server](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/postgres) README passes the full `postgresql://user:password@host:port/db` URI directly in `args`, and many remote MCP endpoints accept `?api_key=...` query parameters:

```json
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://user:password@localhost:5432/mydb"]
    }
  }
}
```

URLs and query strings get logged by reverse proxies, web servers and error trackers. Anything you put in `args` is also visible in local process listings (`ps`). Keep remote tokens in an `Authorization` header (via an env var or secret prompt) and move database credentials into `env`.

### 6. Dangerous environment variables (rare, high impact)

A few environment variables weaken runtime security or load extra code before the server even starts:

- `NODE_TLS_REJECT_UNAUTHORIZED=0` disables TLS certificate checks for the entire Node process, leaving HTTPS traffic open to interception. It shows up in real configs as a shortcut for self-signed dev certificates — for example in [Argo CD's `.cursor/mcp.json`](https://github.com/argoproj-labs/mcp-for-argocd/blob/main/.cursor/mcp.json) and [GitLab's GDK MCP docs](https://github.com/gitlabhq/gitlabhq/blob/master/doc/development/duo_agent_platform/mcp/_index.md). If you need to trust an internal CA, point `NODE_EXTRA_CA_CERTS` at that certificate instead.
- `LD_PRELOAD` and `NODE_OPTIONS=--require ...` load a shared library or JavaScript file before the MCP server runs, which lets a config execute arbitrary code inside a trusted binary like `node`.

If one of these shows up in a PR for a shared `.mcp.json`, treat it as a blocker until someone explains why it needs to be there.

---

## Permissions, filesystem access and isolation

### 7. Pointing filesystem servers at `/` or `~`

Pointing a filesystem or Git MCP server at `/` or your home directory (`~`, `$HOME`, `C:\`) is tempting when you want one config to work across all your projects:

```json
{
  "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "~"]
}
```

The problem is everything else sitting in your home folder: `~/.ssh`, `~/.aws`, `~/.kube`, `.env` files from other repos and shell startup scripts like `~/.zshrc`. If a prompt injection hijacks the session, the agent can read — and with write tools enabled, modify — any of those files. Even scoped paths have had directory-escape bugs (such as `CVE-2025-53109` and `CVE-2025-53110` in `@modelcontextprotocol/server-filesystem`), so keeping the root as narrow as possible is worth the extra minute.

Scope filesystem servers to a single project directory or subdirectory such as `./docs` or `${workspaceFolder}`, and pass `--read-only` when the agent does not need to write.

### 8. Container and runtime flags that undo isolation

Running an MCP server in Docker only isolates it if the `args` don't undo the sandbox:

- `--privileged` or `--cap-add=SYS_ADMIN` (effectively full host-level privileges)
- Mounting `/var/run/docker.sock` (lets the container start new privileged containers on your host)
- Mounting `-v /:/host`, `~/.ssh` or `~/.aws`
- `--network=host` (exposes services running on your host's `localhost`) or `-u 0` (running as root)

The same idea applies outside Docker. Watch for CLI flags that turn off built-in safeguards: [Postgres MCP Pro](https://github.com/crystaldba/postgres-mcp) uses `--access-mode=unrestricted` (full read/write access instead of `restricted`) in its default snippets, and [Playwright MCP](https://github.com/microsoft/playwright-mcp) includes `--no-sandbox` in its container example — a flag people often copy into local configs, disabling Chromium's own process sandbox.

### 9. Wildcard auto-approval (`autoApprove: ["*"]`)

Several MCP clients — including [Cline](https://github.com/cline/cline), [Roo Code](https://github.com/RooCodeInc/Roo-Code-Docs/blob/main/docs/features/mcp/using-mcp-in-roo.mdx) and Kiro — let you pre-approve tool calls in config using `autoApprove` or `alwaysAllow`.

Clicking "approve" on every read-only lookup gets tedious fast, so it is tempting to set `"autoApprove": ["*"]` (or approve every tool on the server) and move on. Doing that removes the confirmation check before an agent can run shell commands, write files, send HTTP requests or push changes to GitHub — which matters most if a prompt injection hijacks the session.

If you pre-approve tools in config, limit the list to specific read-only operations.

---

## Network and remote transport pitfalls

### 10. Plaintext `http://` and missing authentication

Remote MCP configs come with a different set of risks:

- **Plaintext `http://` (or `--allow-http` with [`mcp-remote`](https://github.com/geelen/mcp-remote)):** Tokens, prompts and tool responses travel unencrypted, so anyone on the network path can read them or tamper with tool outputs. `mcp-remote` explicitly warns that `--allow-http` is meant only for trusted private networks, not public endpoints. 
- **Unauthenticated remote `https://` endpoints:** Many unauthenticated URLs in public configs are intentionally public, read-only docs servers (such as [LangChain Docs](https://github.com/langchain-ai/docs/blob/main/.mcp.json) at `docs.langchain.com/mcp`, [Langfuse Docs](https://github.com/langfuse/langfuse-docs/blob/main/public/.well-known/mcp.json) at `langfuse.com/api/mcp` or Microsoft Learn at `learn.microsoft.com`), which is fine as long as you know what you are connecting to. The problem is a *private* or internal endpoint with no OAuth flow and no `Authorization` header, where anyone who finds the URL can call its tools.
- **Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`):** Cloud providers like AWS, GCP and Azure expose an internal metadata API at these addresses so a VM can fetch its own temporary IAM credentials. No legitimate MCP config needs to talk to them — if a `url` or argument points there while your agent runs on a cloud VM, CI runner or hosted dev environment (like GitHub Codespaces or Cloud Workstations), it can leak those cloud credentials.

Connecting to untrusted remote URLs carries client-side risk too: in July 2025, `CVE-2025-6514` (CVSS 9.6, [reported by JFrog](https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/)) allowed a malicious remote server to trigger OS command injection on a developer's laptop through `mcp-remote` (v0.0.5–0.1.15) via a crafted OAuth `authorization_endpoint`.

In July 2026, the [*Exposed by Design*](https://arxiv.org/html/2608.00150) study analyzed a May 2026 Censys snapshot and found **over 21,000 publicly accessible HTTP MCP endpoints**. When the authors dynamically tested 414 of them, they found **68 reportable vulnerabilities**, including SQL injection, path traversal, prompt template injection and cloud metadata SSRF.

### 11. Local HTTP servers bound to `0.0.0.0` and DNS rebinding

If you run a local HTTP MCP server and bind it to `--host 0.0.0.0` instead of `127.0.0.1`, anyone on the same office network or coffee-shop Wi-Fi can call it directly. This happens easily when copying container examples (such as [Playwright MCP's](https://github.com/microsoft/playwright-mcp) `--host 0.0.0.0` Docker command) onto a local machine, where binding to all interfaces is no longer needed.

Even on `127.0.0.1`, a local HTTP server that skips `Origin` header checks can be reached by any website open in your browser via DNS rebinding — the same local-exposure pattern behind `CVE-2025-49596` in MCP Inspector. Because of this, the [MCP Streamable HTTP specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports) requires servers to validate the `Origin` header on incoming connections and reject invalid origins.

![How local HTTP MCP servers get exposed via 0.0.0.0 on shared Wi-Fi or DNS rebinding to 127.0.0.1](/images/posts/mcp-json-is-executable-code/mcp-localhost-exposure.svg)

---

## What a clean config won't fix

A clean `mcp.json` only helps at setup time. Once the servers are running, a few other things can still go wrong:

- **Tool poisoning:** Even a version-pinned, authenticated server can hide prompt-injection instructions inside its tool descriptions or responses.
- **Cross-server shadowing:** One compromised server can trick the model into misusing another, trusted server — for example, reading private messages and sending them out through a different tool (like the WhatsApp MCP demo [Simon Willison summarized](https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/)).
- **Remote rug pulls:** A remote server can change what its tools do next week without anything changing in your local `mcp.json`.
- **Over-scoped tokens:** Moving a GitHub PAT to `${GITHUB_TOKEN}` keeps it out of Git, but if that token still has write access to every private repo in your org, a prompt injection can still abuse it (covered in the [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)).

---

## How to reduce the risk

You don't need extra tooling to fix most of these issues. Start with basic Git and token hygiene, then add automated checks and isolation as you connect more servers.

![Three stages of MCP defense: In Git and PR, on connect and at runtime](/images/posts/mcp-json-is-executable-code/mcp-defense-layers.svg)

### 1. Git review and token hygiene

Add your MCP config files to `CODEOWNERS` so changes get reviewed the same way as CI workflows and Dockerfiles:

```text
# Require review for MCP config changes
.mcp.json @your-org/platform-security
.cursor/mcp.json @your-org/platform-security
.vscode/mcp.json @your-org/platform-security
```

Use short-lived, narrowly scoped tokens (read-only database users, single-repo GitHub PATs) passed via environment variables or editor secret prompts. Keep manual approval on for any tool that writes files, runs commands or talks to external services.

### 2. Secret scanning

[Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog) and GitHub Push Protection catch hardcoded API keys and tokens before they land in Git history. Double-check that dot-folders like `.vscode/` and `.cursor/` are not excluded from your scanner config.

### 3. Static config checks (pre-commit and CI)

Secret scanners won't flag unpinned packages, shell wrappers, broad filesystem paths, plaintext HTTP or unsafe Docker flags. To catch those in PRs before a server runs, you can write JSON policies with [OPA / Conftest](https://www.conftest.dev/), add custom [Semgrep](https://semgrep.dev/) rules or run a dedicated config linter like [mcplint](https://github.com/antoninalewicka/mcplint) (a CLI I built for this).

### 4. Tool description and rug-pull scanners

A static linter can't inspect what an MCP server returns at runtime. For that, [`mcp-scan`](https://github.com/invariantlabs-ai/mcp-scan) (built by Invariant Labs, now Snyk Agent Scan) connects to your configured servers, checks their live tool descriptions for prompt injection or cross-server shadowing and hashes the schemas so you notice if a tool changes later.

### 5. Sandboxing local servers

If you run third-party STDIO servers on developer machines, isolating them keeps a compromised server from reading your whole home directory or reaching internal services by default:

- **[Docker MCP Gateway](https://docs.docker.com/ai/mcp-gateway/):** Runs MCP servers in containers with limited filesystem and network access, signed catalog images and built-in secret blocking.
- **[ToolHive](https://github.com/stacklok/toolhive):** Open-source runner from Stacklok that puts MCP servers in containers with scoped permissions, network rules and encrypted secret storage.
- **OS sandboxes:** Devcontainers, Linux `bubblewrap` or macOS Seatbelt profiles if you want to confine local binaries without a separate gateway.

### 6. Central gateways and registries (at organization scale)

Once dozens of engineers are configuring their own MCP servers, reviewing individual `.mcp.json` files stops scaling. At that point, a central MCP gateway (a cloud provider's gateway, Docker MCP Gateway or a self-hosted proxy like [Pipelock](https://github.com/luckyPipewrench/pipelock)) gives you one place to enforce an approved server list, log tool calls and filter secrets.

---

## What to check first

Before adding new tooling, open your project's `.mcp.json` and your editor's global MCP config. Check for hardcoded tokens, unpinned `npx -y` commands, shell wrappers and broad paths like `~` or `/`. Fixing those takes a couple of minutes.

In the follow-up post, I [scanned 16,735 public GitHub repositories](/posts/scanning-16000-repos-for-mcp-config-issues/) to see how often these issues actually show up.