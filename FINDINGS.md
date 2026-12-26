# Security findings — Scanvik RLHF candidate screening

By Fachruz Rizal (GitHub: fachruz). Static audit at commit `51727ca`. Submitted via the Binary form on 26 Dec 2026.

Invariant tested: `/query` takes a natural-language question, only curated public web evidence should enter the persistent corpus, and a candidate should only be promoted after the statistical gate approves.

## 1. SSRF: the query endpoint fetches a technical-looking query as a URL

Unauthenticated `POST /query` (`apps/server.py`) calls `collect_and_index(query)` before answering. `classify_intent` (`ingestion/router.py`) treats a query that is exactly an internal URL plus a trigger word, e.g. `http://127.0.0.1:11434/api/tags?x=python`, as `technical_docs`. `SitemapCrawlerSource.fetch` (`ingestion/sources/crawler.py`) then GETs the query itself as the URL with `follow_redirects=True`.

`canonicalize_url` (`ingestion/sources/base.py`) only checks scheme and binary extensions: no private/loopback/link-local IP check, no DNS-resolution validation, no redirect re-validation, no download size limit, and URL credentials (`user:pass@host`) pass into provenance, corpus and evidence. `scripts/run_tunnel.sh` exposes port 8000 via Cloudflare Quick Tunnel and the app binds `0.0.0.0`.

Missing authentication is already acknowledged in the repo docs, so that is not the finding. The missed part is that the read-looking query endpoint reaches the host internal network (Ollama 11434, LAN services, cloud metadata `169.254.169.254`). Repo search: `SSRF` / `private IP` / `127.0.0.1` / `allowlist` = 0 hits, while Scanvik's main product docs advertise a pre-flight SSRF/DNS check for DAST.

Provenance is recorded before curation with hardcoded status 200. A response passing the quality filter is indexed, appended to `data/knowledge_corpus.jsonl`, and returned as evidence (dense retrieval has no minimum-score threshold).

Honest boundary: blind SSRF follows directly from the code path. Content exfiltration depends on the internal response passing `curation/filters.py` (≥50 words, stopword density ≥0.10) — internal HTML prose passes; short JSON likely fails curation, but the request is still sent. No runtime PoC was run against this code.

Fix: never fetch a raw query as a URL; explicit URL mode behind auth; public-host allowlist; DNS/IP validation including every redirect; reject URL credentials; streaming size/content-type limits; record provenance after curation with the real status.

Regression tests: loopback/metadata/LAN query URLs rejected with zero outbound requests (mock transport); public-to-private redirect and DNS rebinding rejected; credential URLs rejected and never recorded.

## 2. Gate-rejected candidate can still be promoted

`orchestration/loop_orchestrator.py` stores `candidate_model` before gating and never clears it on `BLOCK_RELEASE`/`TRIGGER_ROLLBACK`. `POST /models/promote` (`apps/server.py`) promotes `orch.candidate_model` without checking `latest_gating_decision`, with an arbitrary caller-supplied version. The HF worker path is fail-closed; this legacy sibling is not. Precondition: an orchestrator cycle has run, hence rank 2.

Fix: clear the candidate on block/rollback and require `latest_gating_decision == APPROVED` in `/models/promote`.

## 3. Poisoned/internal documents are permanent

`ingestion/router.py` skips a document forever if its hash OR canonical URL was seen before, and records provenance before curation, so a rejected or vandalized document blocks its own corrected version permanently (no TTL/revalidation). On restart, `apps/live_knowledge.py` `_load_corpus` ignores the curation verdict and never re-verifies the stored SHA-256, so a persisted internal/poisoned document survives restarts even if curation rules change.

Fix: record provenance after curation with real status; add TTL/revalidation; re-verify hash and re-run curation on load; quarantine failures.

## Smaller notes

- Semantic cache key is only the query embedding (no `top_k`/model/corpus version, TTL `None`); a hit returns stale evidence ignoring documents collected in the same request.
- `supervision_status == "reviewed"` is self-asserted in the corpus file: no reviewer identity/signature, no benchmark-contamination check on instruction/answer, and the answer need not be supported by the source excerpt.

## Deliberately not reported

Already acknowledged in the repo docs: missing API auth, raw web text not training without reviewed instruction/answer data, fail-closed statistical gate, lexical gate scoring, DPO/PPO/GRPO not wired into the served worker, non-durable job state.

## About me

Self-taught builder. I dissect products for security flaws and build guardrails for AI-agent payments. I have not run production RLHF pipelines; what I bring is invariant-first product dissection, which Scanvik's scanner exists to automate.
