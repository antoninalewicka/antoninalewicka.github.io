---
title: "What Google's gVisor sandboxes isolate (and what you own)"
description: "Testing Google Cloud's Gemini Platform Sandboxes (gVisor) across Code Execution, Shell and BYOC to see what the sandbox isolates by default and what your application still has to handle."
publishDate: "03 Jan 2027"
tags: ["gcp", "security", "ai", "sandboxes"]
draft: true
---

Many AI agents now write and run code to analyze files, generate charts or test changes. Unlike normal application code, nobody reviewed those scripts before they run, and they can be influenced by user prompts or external files. If they run on your backend server, a bug or prompt injection can read your env vars, reach your database or exhaust server memory and bring down the app.

Code sandboxes keep that code away from your backend by running it in an isolated, disposable environment. On Google Cloud, Gemini Platform Sandboxes let you send Python, bash or a custom Docker image through an SDK and run it in a gVisor container managed by Google.

I tested the default configuration across three modes to map the shared-responsibility boundary (what the sandbox enforces on its own versus what your application still has to protect, rather than a kernel-escape pentest).

---

## How gVisor compares to Docker and VMs

There are three common ways to isolate untrusted code on Linux:

- **Docker:** gives each container its own filesystem and resource limits and starts in milliseconds. Every container still shares the host's Linux kernel, so a kernel bug can expose the host.
- **Virtual machines:** give each workload its own OS and kernel, which provides much stronger isolation. They are heavier to run and slower to boot, especially when spinning up short-lived sessions.
- **gVisor:** aims for the middle ground between the two. It runs containers like Docker, but intercepts and handles most system calls (files, memory, networking) in a user-space kernel instead of passing them straight to the host kernel, giving you stronger isolation without the boot time and overhead of a full VM. The tradeoff is extra syscall overhead on I/O-heavy workloads and occasional compatibility gaps with less common Linux syscalls.

MicroVMs such as Firecracker or Kata close much of the boot-time gap while keeping a separate kernel per workload, and are used by platforms like AWS Lambda, Fly.io and E2B. They require hardware virtualization (KVM), whereas gVisor can run on standard Linux VMs without nested virtualization, which makes it easier to deploy on existing container platforms like GKE and Cloud Run.

You can run gVisor on your own servers, or use a managed service like Gemini Platform Sandboxes where Google runs it behind an API.

![Comparison of Regular Docker, gVisor Sandbox and Virtual Machine isolation layers](/images/posts/what-a-gvisor-sandbox-isolates/docker-vs-gvisor-vs-vm.png)

---

## Google Cloud's Gemini Platform Sandboxes: the four modes

On the Gemini platform, every sandbox is created under an `AgentRuntime` resource. You do not have to host your agent there: you can use it just to hold your sandboxes and templates, then call them from any backend via the `agentplatform` SDK.

There are four sandbox modes:

- **Code Execution:** a prebuilt Python data-science environment (including `numpy`, `pandas`, `matplotlib`, `scipy`, `sklearn`, `pyarrow` and `tensorflow`) where each snippet runs in the same Python process, so variables and imports carry over between calls like cells in a Jupyter notebook.
- **Shell:** a Linux terminal for running CLI commands, with a persistent `/workspace` directory where files stay on disk between calls.
- **Custom Containers (BYOC):** you build your own `linux/amd64` Docker image with whatever language runtime, libraries or CLI tools your agent needs (for example Node.js, a custom Python environment with `polars` and `duckdb`, `git` or internal packages) and push it to Artifact Registry. Unlike Code Execution and Shell, Google does not provide a built-in runner here, so your container starts its own HTTP server on a configured port (for example a `POST /run` endpoint that runs a script or a specific tool and returns the output). The container is not exposed to the public internet: your app sends requests through the sandbox API, and Google forwards them to that port inside the container.
- **Computer Use:** an isolated Chrome environment for browser agents that navigate websites like a user (taking screenshots, clicking buttons and filling out forms). I skipped this one since this post focuses on running agent-generated code.

From inspecting the container environment, the modes do not even share the same runtime stack: Code Execution exposes `BORG_CONTAINER_RUNTIME`, while Shell and BYOC expose `KUBERNETES_SERVICE_HOST`. They do not share the same feature set either, and only Shell and BYOC currently support pausing, resuming and disk snapshots. In my tests, warm no-op calls on Shell and BYOC were also around an order of magnitude faster than Code Execution (~150–250 ms vs ~2.4 s). Here is how the three modes compare:

| Property           | Code Execution   | Shell                                | BYOC                          |
| ------------------ | ---------------- | ------------------------------------ | ----------------------------- |
| Container user     | `root` (`uid=0`) | `appuser` (`uid=999`)                | Your choice (e.g. `uid=1000`) |
| Default RAM        | `2.0 GiB`        | `512 MiB`                            | Configurable                  |
| Preinstalled tools | Python ML stack  | Minimal (no `git`, `curl`, `pandas`) | Your Docker image             |
| Warm pool          | Built-in         | Configurable                         | Configurable                  |
| Pause / resume     | No               | Yes                                  | Yes                           |
| Disk snapshots     | No               | Yes                                  | Yes                           |
| Outbound internet  | Always off       | Off (opt-in)                         | Off (opt-in)                  |

---

## What the gVisor sandbox actually protects you from

Out of the box, the sandbox isolates five things:

- **No direct host kernel access:** code running in the sandbox cannot reach the host's Linux kernel directly, cutting off most of the host kernel attack surface that container escapes target. All three modes reported a gVisor kernel, confirming gVisor is active in every mode.
- **Per-sandbox resource limits:** each sandbox gets its own CPU and memory ceiling (such as `2.0 GiB` RAM in Code Execution or `512 MiB` in Shell). If generated code allocates too much memory or gets stuck in an infinite loop, it hits an out-of-memory error or timeout inside that single sandbox instead of slowing down or crashing your backend and other users' sessions.
- **Isolated filesystem:** each sandbox gets its own temporary filesystem, separate from the host and from every other sandbox. Even if generated code tries to read config files or run `rm -rf`, it can only affect its own disposable disk, which is wiped when the sandbox is deleted or expires.
- **No outbound network or metadata access:** by default, the sandbox has no internet access (only Shell and BYOC templates can opt in), stopping generated code from downloading packages or sending data to external hosts. Requests to the GCP metadata server (`169.254.169.254`) are blocked as well, so code inside the container cannot fetch temporary cloud credentials.
- **Three-layer credential separation:** your app's GCP permissions never reach the container running untrusted code. As described in [Google's sandbox security docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox), credentials are split across three layers:
  1. Your agent app calls the sandbox API using its own GCP service account (with the `roles/aiplatform.user` IAM role, which allows creating and running sandboxes).
  2. Google's sandbox service pulls your container image from Artifact Registry and starts the container.
  3. The sandbox container itself has no cloud identity, no GCP credentials and no secrets in its environment variables.

Here is the script I ran in each mode to check the kernel, user, env vars and network boundaries:

```python
import os
import platform
import urllib.request

SENSITIVE_KEYWORDS = ("GOOGLE", "GCP", "TOKEN", "SECRET", "KEY")
URLS_TO_CHECK = [
    ("http://169.254.169.254/computeMetadata/v1/", {"Metadata-Flavor": "Google"}),
    ("https://example.com", {}),
]

print("kernel:", platform.release())
print("uid:", os.getuid(), "cwd:", os.getcwd())

sensitive_env = [
    key for key in os.environ
    if any(word in key.upper() for word in SENSITIVE_KEYWORDS)
]
print("sensitive env vars:", sensitive_env)

for url, headers in URLS_TO_CHECK:
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=3) as resp:
            print(f"{url} -> REACHABLE ({resp.status})")
    except Exception as exc:
        print(f"{url} -> BLOCKED ({type(exc).__name__})")
```

Here is the output from Code Execution (Shell and BYOC returned the same `4.19.0-gvisor` kernel, empty env list and `URLError` for both URLs, differing only in `uid` and `cwd`):

```text
kernel: 4.19.0-gvisor
uid: 0 cwd: /home/bard
sensitive env vars: []
http://169.254.169.254/computeMetadata/v1/ -> BLOCKED (URLError)
https://example.com -> BLOCKED (URLError)
```

This is a sanity check of the default boundaries (kernel, env vars, metadata server and outbound HTTPS/DNS), not a kernel-escape audit. Code Execution also runs as `uid=0` (`root`), while Shell runs as `appuser` (`uid=999`) with no `sudo` (in BYOC, it depends on the `USER` instruction in your Dockerfile). Root inside gVisor does not give host root access, since syscalls terminate in gVisor's user-space Sentry, but it does let code modify system files or installed Python packages inside that container for the rest of its lifetime.

![Three-layer identity and trust boundary between Agent App, Google Managed Sandbox Service and Untrusted gVisor Container](/images/posts/what-a-gvisor-sandbox-isolates/three-layer-identity.png)

The sandbox covers the host, network and GCP credentials. Above that layer, your app still owns four things: state, output handling, logging and cleanup.

---

## 1. Shared state across turns

By default, sandboxes keep their state between calls so an agent does not have to reload files or rerun setup on every step. Code Execution keeps the same Python process alive for up to 14 days, and Shell and BYOC preserve files on disk for up to 7 days.

Nothing resets between calls on its own. If a sandbox is reused across users or unrelated tasks, one run can see files and variables left behind by another. Even inside a single session, an earlier script can modify memory or disk state and quietly affect later steps.

### Shared Python memory (Code Execution)

In Code Execution, every call runs inside the same long-lived Python process. Teams sometimes build their own warm pool by reusing idle sandboxes across requests to cut cold starts and billing. In that setup, any variables in memory and files written to `/tmp` from one user stay accessible to whoever gets the sandbox next.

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

Cleaning up global variables or `/tmp` is not enough to make a reused sandbox safe either. Imported modules stay cached in `sys.modules`, so if an earlier run monkey-patches a library function in memory (such as `pandas.read_csv`), a fresh `import` in the next request still runs the modified version without raising an error.

![Code Execution shared Python memory and /tmp leaking from User A to User B when reusing a sandbox](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-memory-bleed.png)

### Persistent files on disk (Shell and BYOC)

In Shell, every command starts a fresh process, so nothing carries over in memory. In BYOC, process lifecycle is up to your container. In both modes, the container's filesystem stays intact across turns (including `/tmp` and your working directory, which defaults to `/workspace` in Shell).

Reusing a sandbox across users exposes those files to the next request. Within a single session, a persistent working directory also enables import shadowing: Python checks the current directory before its standard library, so if turn 1 unpacks an untrusted archive containing `csv.py` into `/workspace`, a later script running `import csv` executes that file instead of Python's built-in module:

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

![Persistent /workspace in Shell and BYOC allowing /workspace/csv.py to shadow Python stdlib import csv](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-workspace-shadowing.png)

### How to handle it in your app

- **One sandbox per session:** tie each sandbox to a single user session instead of pooling sandboxes across users or unrelated chats.
- **Separate untrusted inputs from sensitive steps:** if a workflow inspects an uploaded archive or external repo before running sensitive logic, do not run both in the same sandbox. When you do not need multi-turn state, spin up a fresh sandbox per task and delete it when done.
- **Run Python with `-I` or `-P` in Shell and BYOC:** the `-I` (isolated) flag tells Python to ignore the current directory and `PYTHONPATH`, and `-P` (`PYTHONSAFEPATH=1` on Python 3.11+) drops only the current directory from `sys.path`. Either stops a stray file in `/workspace` from shadowing the standard library (both also block importing local helper modules from `/workspace`, so they fit standalone commands better than multi-file repos).

---

## 2. Untrusted sandbox output

Turning off outbound internet does not close the data path out of the sandbox. Every run still returns `stdout`, `stderr` and generated files to your app, where they go straight back into the LLM context or out to end users.

- **Indirect prompt injection through `stdout`:** if a script reads an untrusted CSV, PDF or Git repo containing hidden instructions and prints them, the model sees that text in its next turn and may follow it by calling other tools outside the sandbox (sending email, writing to a database or calling an internal API).
- **Unsafe generated files:** returning agent-generated artifacts directly carries three common risks. **HTML and SVG** can embed JavaScript, so serving them from your app's own origin gives that script access to the logged-in user's session (XSS). **CSV** cells starting with `=`, `+`, `-` or `@` are evaluated as formulas in Excel and similar spreadsheets. **Oversized files** can exhaust memory or disk if your backend reads them back without checking size limits first.

![Untrusted sandbox output: how stdout or generated files from an offline sandbox can still affect the LLM or end users](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-return-channel.png)

### How to handle it in your app

- Truncate `stdout` and `stderr` before passing them back to the LLM, and gate side-effecting tools (email, database writes, external APIs) with allowlists or user confirmation instead of relying on system prompts.
- Prefer PNG over SVG or HTML for charts, and prefix non-numeric CSV cells starting with `=`, `+`, `-` or `@` with a single quote (`'`).
- Enforce a maximum file size before reading generated files into memory, and serve downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (or from a separate origin) so embedded scripts cannot touch your app's session.

---

## 3. Audit logs stop at the API boundary

Google Cloud's audit logging leaves two gaps here (details in [Google's audit logging docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox/manage-sandboxes#audit-logging-and-monitoring)):

- **Executions are not logged by default.** GCP logs sandbox lifecycle events (create, pause, delete) automatically, but individual `ExecuteCode` and `ExecuteSandboxEnvironment` calls only appear in Cloud Audit Logs if you turn on `DATA_WRITE` logging for `aiplatform.googleapis.com`.
- **Nothing inside the container is logged.** Even with `DATA_WRITE` enabled, Cloud Audit Logs only record API-level metadata (who called which sandbox and when). The code or commands that ran, child processes, files written on disk and `stdout`/`stderr` never show up there.

To track what an agent actually ran, you have to add logging yourself. Each option has limits:

- **Turn on `DATA_WRITE` for `aiplatform.googleapis.com`.** This adds execution calls to Cloud Audit Logs, so GCP records which service account called which sandbox and when. It still logs only API metadata, not the code or output, and because `DATA_WRITE` applies across `aiplatform.googleapis.com`, it can add noticeable Cloud Logging volume if the same project serves heavy Vertex AI traffic.
- **Log calls in your app.** From your app wrapper or agent tool callbacks, send `user_id`, `session_id`, `sandbox_id`, the submitted code or command, exit status, duration and truncated `stdout`/`stderr` to Cloud Logging or OpenTelemetry. This covers inputs and outputs across all modes, but it cannot see child processes or file changes made inside a script.
- **Inspect disk state in Shell and BYOC.** Shell supports filesystem snapshots if you need to check state after a run. In BYOC, your runner can diff the working directory before and after a command and return the changed files alongside `stdout` (the container is offline, so it cannot ship logs directly). That takes more work to build and maintain, and neither option gives you full process-level auditing inside a managed sandbox.

---

## 4. Idle sandboxes and cleanup

A sandbox does not stop billing when a script finishes. You pay for the whole time it stays in `STATE_RUNNING`, including the gaps between user messages and any time left after a user closes the tab.

How you handle idle time depends on the mode. Code Execution has no `pause()`, and in my tests a sandbox left idle for nearly half an hour kept running with no auto-pause. With a 14-day (336-hour) default TTL and a `$0.188/hour` rate (at the time of writing), a single forgotten sandbox adds up to around `$63` before it expires. Unless your app sets a shorter TTL at creation time (for example 30 minutes) and deletes sandboxes when a session ends, idle instances keep running until they expire.

Shell and BYOC do support `pause()`, `resume()` and disk snapshots, so you can pause a sandbox during idle periods instead of paying for compute. Testing Shell turned up a mismatch with the docs: [Google's lifecycle docs](https://docs.cloud.google.com/gemini/platform/scale/sandbox/manage-sandboxes) say requests to a paused sandbox fail until you call `resume()`, but in practice sending a command returns `503 UNAVAILABLE` and starts resuming the sandbox automatically. Calling `resume()` yourself right after that `503` then fails with `400 FAILED_PRECONDITION`, so waiting briefly and retrying the command is simpler.

![Idle sandbox lifecycle: Code Execution staying running until 14-day TTL versus Shell and BYOC pause and auto-resume](/images/posts/what-a-gvisor-sandbox-isolates/sandbox-idle-lifecycle.png)

---

## Wrapping up

If you are already on Google Cloud and need to run agent-generated code, Gemini Platform Sandboxes are a practical choice. The container isolation holds up out of the box, and you get native IAM integration without managing gVisor or network policies yourself. If you are not tied to GCP or want more control over cold starts and the runtime, platforms like E2B (Firecracker microVMs) and Modal (custom gVisor runtime), or self-hosted gVisor/Firecracker, are worth comparing before committing.

The main gaps right now are observability, which stops at API-level audit logs, and the lack of `pause()` in Code Execution.
