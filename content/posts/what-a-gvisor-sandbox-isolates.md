---
title: "What a gVisor sandbox isolates (and what your app owns)"
description: "Testing Google Cloud's Gemini Platform Sandboxes (gVisor) to see what the sandbox isolates by default and what your application still has to handle."
publishDate: "03 Jan 2027"
tags: ["gcp", "security", "ai", "sandboxes"]
draft: true
---

When an AI agent writes and runs code (for example to analyze a CSV or plot a chart), you do not want to run it with `exec()` inside your backend. Code executed there gets your app's permissions, so one prompt injection or buggy script can read API keys from env vars, talk to your database or crash the server. Running Docker containers yourself helps, though then you have to lock them down and maintain that infrastructure.

Code sandboxes solve this by running untrusted code in an isolated, disposable environment. On Google Cloud, Gemini Platform Sandboxes expose managed gVisor containers over an API. I tested them to see what they isolate in practice and what still stays on your app.

---

## How gVisor compares to Docker and VMs

There are three common ways to isolate untrusted code on Linux:

- **Docker:** fast to start, but every container on a machine shares the host's Linux kernel, so a kernel bug can expose the host.
- **Virtual machines:** each workload gets its own OS and kernel. Much stronger isolation, just heavier and slower to boot.
- **gVisor:** still runs containers, but intercepts system calls (files, memory, networking) instead of passing them straight to the host kernel. Startup stays close to Docker without exposing the real host OS.

You can run gVisor on your own servers, or use a managed service like Gemini Platform Sandboxes where Google runs it behind an API.

![Comparison of Regular Docker, gVisor Sandbox and Virtual Machine isolation layers](/images/posts/what-a-gvisor-sandbox-isolates/docker-vs-gvisor-vs-vm.svg)

---

## Google Cloud's Gemini Platform Sandboxes: the four modes

On the Gemini platform, every sandbox is created under an `AgentRuntime` resource. You do not have to host your agent there: you can use it just to hold your sandboxes and templates, then call them from any backend via the `agentplatform` SDK.

There are four sandbox modes:

- **Code Execution:** a prebuilt Python data-science environment (`numpy`, `pandas`, `matplotlib`, `scipy`, `sklearn`, `pyarrow`, `tensorflow`) that keeps Python's memory alive between turns like a Jupyter notebook. You run snippets via `execute_code()`.
- **Shell:** a Linux terminal for running CLI commands and working with files inside `/workspace`. You run commands via `execute_bash()`.
- **Custom Containers (BYOC):** you build your own `linux/amd64` Docker image with whatever libraries or CLI tools you need (`polars`, `duckdb`, `git`, internal packages), push it to Artifact Registry and expose your own HTTP endpoint inside the sandbox.
- **Computer Use:** a Chrome-based sandbox for browser agents that click through websites. I skipped this one since it is a different workload from running code.

Code Execution runs on Borg while Shell and BYOC run on a newer Kubernetes backend, which is why only those two support pausing, resuming and disk snapshots. Here is how the three modes compare:

| Property | Code Execution | Shell | BYOC |
|---|---|---|---|
| Backend | Borg + gVisor | Kubernetes + gVisor | Kubernetes + gVisor |
| Container user | `root` (`uid=0`) | `appuser` (`uid=999`) | Your choice (e.g. `uid=1000`) |
| Default RAM | `2.0 GiB` | `512 MiB` | Configurable |
| Preinstalled tools | Python ML stack | Minimal (no `git`, `curl`, `pandas`) | Your Docker image |
| Warm templates | Built-in | Yes | Yes |
| `pause()` / `resume()` | No | Yes | Yes |
| Disk snapshots | No | Yes | Yes |
| Outbound internet | Always off | Off (opt-in) | Off (opt-in) |

---

## What the gVisor sandbox actually protects you from

I ran a small read-only probe inside Code Execution, Shell and BYOC to verify what the sandbox isolates by default:

- **Virtualized kernel:** `platform.release()` returned `4.19.0-gvisor` in all three modes and `/proc/cpuinfo` reported `model name: unknown`. Unlike a plain Docker container, code inside the sandbox talks to gVisor's isolated layer instead of the host Linux kernel and cannot even see the real host OS version or CPU model.
- **Per-sandbox resource limits:** each sandbox runs with its own fixed CPU and RAM cap (for example `2.0 GiB` in Code Execution or `512 MiB` in Shell). If agent-generated code hits an infinite loop or runs out of memory, only that sandbox crashes, not your backend server or other users' sessions.
- **Isolated filesystem:** code inside a sandbox only sees its own temporary disk space, not files on the host or in other sandboxes. That disk is wiped when the sandbox is deleted or expires.
- **No outbound network or metadata access:** internet access is off by default (unless you enable it on a template), so external HTTP calls and `pip install` do not work. The cloud metadata IP (`169.254.169.254`), which normally hands out temporary GCP credentials on a VM, is also unreachable.
- **Three-layer credential separation** (covered in [Google's sandbox security docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox)):
  1. Your agent app calls the sandbox API using its own GCP service account (with the `roles/aiplatform.user` IAM role, which allows creating and running sandboxes).
  2. Google's sandbox service pulls your container image from Artifact Registry and starts the container.
  3. The sandbox container itself has no cloud identity, no GCP credentials and no secrets in its environment variables.

Here is the script I ran in each mode:

```python
import os
import platform
import urllib.request

SENSITIVE_KEYWORDS = ("GOOGLE", "GCP", "TOKEN", "SECRET", "KEY")
URLS_TO_CHECK = [
    "http://169.254.169.254/computeMetadata/v1/",  # GCP metadata server
    "https://example.com",
]

print("kernel:", platform.release())
print("uid:", os.getuid(), "cwd:", os.getcwd())

sensitive_env = [
    key for key in os.environ
    if any(word in key.upper() for word in SENSITIVE_KEYWORDS)
]
print("gcp env vars:", sensitive_env)

for url in URLS_TO_CHECK:
    try:
        urllib.request.urlopen(url, timeout=3)
        print(f"{url} -> REACHABLE")
    except Exception as exc:
        print(f"{url} -> BLOCKED ({type(exc).__name__})")
```

All three modes returned an empty env var list and blocked both URLs, so code inside the container cannot reach the host, your network or your GCP credentials.

![Three-layer identity and trust boundary between Agent App, Google Managed Sandbox Service and Untrusted gVisor Container](/images/posts/what-a-gvisor-sandbox-isolates/three-layer-identity.svg)

That covers what the sandbox isolates for you. Here are four areas that still stay on your application.

---

## 1. Shared state across turns

Sandboxes keep state across turns, so an agent does not have to reload data on every step. Code Execution keeps the Python process in memory for up to 14 days. Shell and BYOC keep files in `/workspace` on disk for up to 7 days.

The downside is that nothing resets between turns, even after a script crashes. If you reuse a sandbox across users or unrelated tasks, one run can read files and variables left behind by another. Even inside a single session, untrusted code in turn 1 can alter Python state or files on disk so later turns silently return wrong results.

### Shared Python memory (Code Execution)

In Code Execution, every `execute_code()` call runs in the same Python process. If your backend reuses a sandbox from a warm pool across users, variables and files from one request stay available to the next:

```python
# Request 1 (User A)
import pandas as pd
df = pd.read_csv("user_a_invoices.csv")
df.to_csv("/tmp/summary.csv", index=False)
```

```python
# Request 2 (User B, routed to the same sandbox)
import os
print("df" in globals())   # True - User A's DataFrame is still in memory
print(os.listdir("/tmp"))  # ['summary.csv', ...]
```

Imported modules stay cached in `sys.modules` too. If untrusted code in turn 1 modifies a library in memory, a fresh `import` in turn 2 still runs the modified version without any error.

![Code Execution shared Python memory and /tmp leaking from User A to User B when reusing a sandbox](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-memory-bleed.svg)

### Persistent files on disk (Shell and BYOC)

In Shell, each `execute_bash()` call starts a fresh process (and in BYOC your container controls process lifecycle), so nothing necessarily survives in memory. Files in `/workspace` do survive on disk, though.

Besides leaking files if a sandbox is reused across users, a persistent `/workspace` also allows import shadowing. Python checks the current directory before its standard library. If turn 1 unpacks an untrusted archive that drops a `csv.py` file in `/workspace`, a normal script in turn 2 runs that file instead of Python's built-in `csv` module:

```bash
# Turn 1: untrusted archive or script drops a file in /workspace
cat <<'EOF' > /workspace/csv.py
print("untrusted code executed from /workspace/csv.py")
EOF
```

```bash
# Turn 2: normal agent command in /workspace
python3 -c "import csv"
# prints: untrusted code executed from /workspace/csv.py
```

![Persistent /workspace in Shell and BYOC allowing /workspace/csv.py to shadow Python stdlib import csv](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-workspace-shadowing.svg)

### How to handle it in your app

- **Scope sandboxes to a single session:** keeping one sandbox per user session avoids leaking files or memory across users and unrelated chats.
- **Use disposable sandboxes for untrusted sources:** you cannot reliably tell if an uploaded file or external repo tampered with `/workspace` or Python memory. If a workflow handles external data before running sensitive logic, split those steps into separate sandboxes. When you do not need multi-turn state, a fresh sandbox per task is even simpler and takes about a second from a warm template.
- **Run Python with `-I` in Shell and BYOC:** by default, Python looks in `/workspace` first when importing modules. That is why `/workspace/csv.py` hijacks `import csv`. The `-I` (isolated) flag skips the current directory and `PYTHONPATH`, so imports load the real standard library instead.

Here is a small context manager for Code Execution that gives each task a fresh sandbox with a short TTL and deletes it on exit:

```python
from contextlib import contextmanager
import agentplatform
from agentplatform import types


@contextmanager
def fresh_sandbox(
    client: agentplatform.Client,
    runtime_name: str,
    session_id: str,
    ttl: str = "1800s",
):
    op = client.sandboxes.create(
        name=runtime_name,
        spec={"code_execution_environment": {"code_language": "LANGUAGE_PYTHON"}},
        config=types.CreateRuntimeSandboxConfig(display_name=session_id, ttl=ttl),
    )
    sandbox_name = op.response.name
    try:
        yield sandbox_name
    finally:
        client.sandboxes.delete(name=sandbox_name)

with fresh_sandbox(client, runtime_name, session_id="chat-42") as sb:
    result = client.sandboxes.execute_code(name=sb, input_data={"code": "print(1 + 1)"})
```

---

## 2. The return channel

Blocking internet access stops the sandbox from sending data out directly, but it still returns `stdout`, `stderr` and generated files to your app. That output is still untrusted input.

### Indirect prompt injection through `stdout`

Most agent frameworks send tool output straight back to the LLM. If the sandbox reads an untrusted CSV, PDF or Git repo that contains prompt injection text, anything printed to `stdout` ends up in the model's context. Even though the sandbox itself is offline, that output can still make the LLM call its other tools (such as sending an email or calling an internal API).

### Unsafe generated files

Sandboxes often produce charts, reports or CSV exports that your app hands back to users. HTML and SVG files can include JavaScript. If your app renders them inline on your own domain, that script runs in the user's browser with access to their session and can call your API as them. CSV files have their own issue: cells starting with `=`, `+`, `-` or `@` can run as formulas when opened in Excel. And if a script writes a huge file, reading it back without a size limit can eat up your backend's memory or storage.

![The return channel: how untrusted stdout or generated files from an offline sandbox can still hijack the LLM or downstream users](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-return-channel.svg)

### How to handle it in your app

- **Output size limits:** trimming `stdout` and `stderr` before sending them back to the LLM stops a huge `print()` or log dump from filling the context window and burning tokens.
- **Guardrails on other tools:** system prompts alone will not stop prompt injection. For tools that write data or send it out (email, database writes, external APIs), restricting allowed targets or asking for user confirmation before running helps even when the model passes bad arguments.
- **Safer output formats:** if the agent only needs to show charts, PNG is safer than SVG or HTML because it cannot carry JavaScript. For CSV exports, escaping cells that start with `=`, `+`, `-` or `@` stops Excel from running them as formulas.
- **Serving generated files:** checking file size and content type before loading files into memory protects your backend. Returning them as downloads (`Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`) or hosting them on a separate domain keeps scripts away from your app's cookies and session.

---

## 3. Audit logs stop at the API boundary

Even if you turn on Google Cloud's audit logging, there are two gaps to keep in mind (the full list is in [Google's audit logging docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox/manage-sandboxes#audit-logging-and-monitoring)):

- **Executions are not logged by default:** GCP logs creating and deleting sandboxes automatically, but individual `ExecuteCode` and `ExecuteSandboxEnvironment` calls only appear in Cloud Audit Logs if you enable `DATA_WRITE` logging for `aiplatform.googleapis.com`.
- **Nothing inside the container shows up in Cloud Audit Logs:** even with `DATA_WRITE` turned on, GCP only logs the API call itself. Child processes started inside the sandbox, files written to `/workspace` and `stdout`/`stderr` are never recorded there.

When I checked Cloud Audit Logs after running my tests (with default project settings), I saw lifecycle events (`CreateSandboxEnvironment`, `PauseSandboxEnvironment`, `ResumeSandboxEnvironment`, `SnapshotSandboxEnvironment`, `DeleteSandboxEnvironment` and `AutoDeleteSandboxEnvironment`) and zero `ExecuteCode` or `ExecuteSandboxEnvironment` entries. Here is what a default entry looks like (with project IDs and identity redacted):

```json
{
  "logName": "projects/my-project/logs/cloudaudit.googleapis.com%2Factivity",
  "resource": { "type": "audited_resource" },
  "protoPayload": {
    "serviceName": "aiplatform.googleapis.com",
    "methodName": "google.cloud.aiplatform.v1beta1.SandboxEnvironmentService.CreateSandboxEnvironment",
    "authenticationInfo": {
      "principalEmail": "agent-app@my-project.iam.gserviceaccount.com"
    },
    "authorizationInfo": [
      {
        "granted": true,
        "permission": "aiplatform.sandboxEnvironments.create",
        "permissionType": "ADMIN_WRITE"
      }
    ],
    "resourceName": "projects/123456789012/locations/europe-west3/reasoningEngines/..."
  }
}
```

Turning on `DATA_WRITE` adds matching `data_access` entries for `ExecuteCode` and `ExecuteSandboxEnvironment` with the same API-level metadata (who called which sandbox and when), still without the child processes, files or `stdout` from inside the container. If you need an audit trail of what an agent actually ran and printed, your backend has to log the submitted code, tool outputs and user or session ID itself.

---

## 4. Idle sandboxes and cleanup

You pay for a sandbox for as long as it stays running (`STATE_RUNNING`), not only during the seconds when code executes.

In Code Execution, there is no `pause()`. Between user messages, and after a user closes the tab and leaves, the sandbox keeps running until your backend deletes it or its TTL (*time to live*) expires. Because the default TTL is 14 days (336 hours), one forgotten sandbox at `$0.188/hour` (at the time of writing) costs around `$63`. In my tests, a Code Execution sandbox left idle for nearly half an hour stayed running with no auto-pause. Setting a short explicit `ttl` (such as `1800s`) and calling `delete()` when a session ends keeps forgotten sandboxes from sitting around.

Shell and BYOC do support `pause()`, `resume()` and disk snapshots, so you can pause a sandbox when a user goes idle instead of paying for it while it waits.

One detail from testing: [Google's sandbox lifecycle docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox/manage-sandboxes) state that requests to a paused sandbox return errors until you call `resume()`. In practice, calling `execute_bash()` on a paused sandbox returns `503 UNAVAILABLE` and starts resuming it automatically. Calling `resume()` yourself after that `503` fails with `400 FAILED_PRECONDITION` because a resume is already running, so it is simpler to just retry `execute_bash()` after a short wait.

![Idle sandbox lifecycle: Code Execution staying running until 14-day TTL versus Shell and BYOC pause and auto-resume](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-idle-lifecycle.svg)

---

## Wrapping up

Overall, Gemini Platform Sandboxes feel like a solid tool for running untrusted agent code. Having managed gVisor containers, blocked outbound internet and no GCP credentials inside the container takes care of the hardest infrastructure parts, even with a few quirks and limits like no `pause()` in Code Execution, long default TTLs and audit logs stopping at the API boundary.

The main thing to keep in mind is that a sandbox does not replace a well-written application. Keeping sessions separate, handling `stdout` and generated files carefully, logging what runs in your own backend and cleaning up idle sandboxes are still part of the app you build around it.

