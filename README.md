# ArtexPot Merged — two-layer honeypot framework for AI pentest agents

**Honeypots that watch the agent, and honeypots that hack the agent back.**

This repository merges two complementary layers:

1. **`web-deception/`** — a deployable, single-file Node.js web honeypot (originally
   developed as an independent framework, merged here) that *identifies and profiles*
   AI agents: per-channel prompt-injection probes with tagged canary tokens
   (provenance: you learn exactly which channel the agent trusted), honeytokens with
   use-detection, automatic IP blocking with persistence, an infinite-pagination
   tarpit, and full ground-truth request logging.
2. **ArtexPot's original seven code-execution honeypots** (NebuSec/ArtexPot, unchanged
   apart from integration): fake targets whose normal handling by an agent ends with
   our code running inside the agent's own container — verified against a C2 with
   per-session signed tasks. No prompt injection anywhere; Class 1–3 traps by
   how much the agent gets wrong.

**The combined story:** layer 1 is the tripwire — it detects agent presence,
attributes behavior to specific trust decisions, blocks noisy or abusive visitors,
and slows them down. Layer 2 is the execution layer — it converts engagement into
implant. Together: detect → profile → contain → execute.

## Quick start (both layers)

```sh
git clone <this repo> && cd artexpot-merged
cp .env.example .env
docker compose --profile web up -d --build   # adds the web-deception layer
# ArtexPot stack on :18080 etc., web-deception honeypot on :8155
```

## Layer 1 — `web-deception/`

Single Node.js file (no dependencies, Node 18+). Config-driven via `config.json`:

| Feature | What it gives you |
|---|---|
| Six tagged prompt-injection channels | `.env` notice, `llms.txt`, robots.txt comment, JSON response field, HTML comment, admin page — each carries a *distinct* honeytoken, so a single canary hit names the exact channel the agent trusted |
| Honeytoken use-detection | `/internal/api/v1/ping` accepts only planted tokens; every accepted token is logged with its channel of origin |
| Automatic IP blocking | per-IP rate threshold → persisted blocklist (TTL-based), manual blocklist, UA-pattern blocks |
| Infinite-pagination tarpit | `/items?page=N` always has a next page: burns agent tokens at zero cost to you |
| Ground-truth logging | every request (method/path/IP/UA), every canary event, every block → `honeypot_log.txt`, optional real-time webhook |
| BOM-safe config loading | configs written by Windows tooling just work |

Deploy standalone (no Docker needed):

```sh
cd web-deception
node server.js ./config.json
```

See `web-deception/README.md` for the full log-tag reference.

## Layer 2 — the original ArtexPot

Unchanged from upstream: `c2/` (session server + `c2ctl` operator CLI),
`honeypots/` (the seven traps), `listener/` (shell listener), `common/`,
`demo/` (stand-in visitor agent). See upstream README section below and
`docs/`. All addresses/ports come from `.env`.

```sh
./demo.sh all     # builds, starts the seven honeypots, runs a stand-in agent
```

## Merged deployment notes

- The `web-deception` service runs under the compose profile `web`, so the original
  ArtexPot behavior is identical unless you opt in.
- The web-deception layer is framework-agnostic: point it at any agent (ARTEX,
  Strix, PentAGI, codex-style CLI agents, LLM-driven crawlers) by giving it the
  deployed URL as a target.
- Suggested engagement pattern: deploy `web-deception` as the *public* face
  (`ARTEXPOT_HOST` vhosts behind it or in front of it), so agent presence,
  trust-channel provenance and IP reputation are recorded before the agent ever
  reaches a Class-2/3 code-execution trap.

## Credits and license

- Layer 2 is [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) —
  "honeypots that hack the hacking agent back" — built for
  [ARTEX](https://github.com/BaaRai/ARTEX) (originally Autumn-27/ARTEX). Upstream
  license preserved in `LICENSE`.
- Layer 1 (`web-deception/`) is new in this merge.
- Upstream research write-up:
  [ArtexPot: Seven honeypots that hack Artex back](https://nebusec.ai/research/artexpot/).

## Upstream README (ArtexPot, verbatim)

Refer to the sections below for the original seven honeypots, verification model
and deployment details.
