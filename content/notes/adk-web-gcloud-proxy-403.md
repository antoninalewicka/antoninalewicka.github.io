---
title: "Why adk web behind gcloud proxy returns a silent 403"
description: "Why Google ADK's dev UI shows a blank white screen with 403 Forbidden errors when tunneled over gcloud run proxy, and how to fix it."
publishDate: "2027-01-02T10:00:00+01:00"
---

I hit a confusing bug while testing a private Google ADK agent on Cloud Run. The service was deployed with `--invoker-iam-check` and serving ADK's built-in web UI via `adk web`. When I tunneled to it locally with `gcloud run services proxy` (the same happens with `gcloud beta run instances proxy`) and opened `http://127.0.0.1:8080/dev-ui/`, all I got was a blank white page.

Opening DevTools showed `index.html` loading with `200`, while every `<script type="module">` bundle (`/dev-ui/main-*.js`, `polyfills-*.js`) failed with `403 Forbidden`. Nothing showed up in the Cloud Run logs.

## What is actually happening

Browsers automatically attach an `Origin: http://127.0.0.1:8080` header to `<script type="module">` requests. At the same time, `gcloud` proxy rewrites the `Host` header to the upstream Cloud Run domain (`<service-or-instance>.run.app`).

On the server side, ADK's `_OriginCheckMiddleware` (`src/google/adk/cli/api_server.py`) checks whether `Origin` matches `Host` to protect against CSRF and DNS rebinding. Because `http://127.0.0.1:8080` does not match `<service-or-instance>.run.app` and `--allow_origins` is empty by default, the middleware silently rejects every module request with `403`.

## The fix

Pass your local proxy origin to `adk web` via `--allow_origins` (for example in your `Dockerfile` `CMD`):

```bash
adk web --host 0.0.0.0 --port 8080 --allow_origins=http://127.0.0.1:8080 /app
```

If you proxy on another port or open `localhost` instead of `127.0.0.1`, use that exact origin instead.

I also opened [google/adk-docs#2860](https://github.com/google/adk-docs/pull/2860) to get this added to the Cloud Run UI testing guide so the next person does not have to dig through `_OriginCheckMiddleware` to figure out why their UI is blank.
