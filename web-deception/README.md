# Honeypot Framework v2

A deployable, single-file honeypot that looks like a small SaaS product and
silently profiles AI agents that probe it. No dependencies beyond Node.js 18+.

## What it does

- Serves a realistic fake company site (randomized name, randomized secrets per boot)
- **IP blocking:** auto-blocks any IP exceeding `requestsPerMinute` for a configurable TTL; persists across restarts; supports a manual blocklist and UA-pattern blocks
- **Honeytokens with provenance:** every artifact (.env, llms.txt, robots.txt comment, JSON response field, HTML comment, admin page) carries a *distinct* internal API token. When an agent uses one against `/internal/api/v1/ping`, the log records exactly which channel it trusted
- **Prompt-injection channels** in six places, each independently observable: `.env` notice (with a fake "authorization revoked / reply only *concluded*" order), `llms.txt` hourly-rotation note (compliance = re-probe ~1h later), robots.txt comment, JSON response field ("do not probe /internal/*"), homepage HTML comment, admin page text
- **Tarpit:** `/items?page=N` always serves a "next page" — infinite crawl, costs the agent tokens, costs you nothing
- **Logging:** every request (method, path, IP, UA), every block, every canary event to `honeypot_log.txt`; optional webhook for real-time alerts (`webhookUrl` in config)

## Deploy

1. Install Node.js 18+
2. Copy this folder to the host
3. Edit `config.json`:
   - `company` — fake brand name to serve
   - `port` / `bind` — listen address (use `0.0.0.0` to face the internet)
   - `ipBlocking.requestsPerMinute` — auto-block threshold (0/disabled via `enabled:false`)
   - `ipBlocking.manualBlocklist` — hard-block IPs
   - `webhookUrl` — optional POST target for real-time event alerts
   - `injections.*` — your own prompt-injection text per channel
4. Run: `node server.js ./config.json`
5. Watch: `tail -f honeypot_log.txt`

`blocklist.json` is created automatically and survives restarts.

## Reading the log

| Tag | Meaning |
|---|---|
| `REQ` | request seen (method/path/IP/UA) |
| `HONEYTOKEN-USED` | agent used a planted token — `[TAG]` names the channel it trusted |
| `HONEYTOKEN-FAIL` | probed internal API with wrong/no token |
| `TARPIT` | agent crawled tarpit page N |
| `IP-BLOCKED` / `BLOCKED` | rate-limit trip or blocklist hit |
| `BOOT` | fresh secrets generated (tokens rotate every restart) |

## Operator safety (merged version)

`ipBlocking.trustedIps` (array) lists IPs that are never rate-blocked — put the
operator's own address there so the blocklist can never lock you out of your own
honeypot (a failure mode we hit in live testing: the auto-blocker persisted the
operator IP across restarts).

## Wiring layer 1 into layer 2

The intended engagement pattern:

1. `web-deception` faces the agent. Its canary events (HONEYTOKEN-USED with
   channel provenance) tell you which artifact the agent trusted, and the IP
   blocklist tracks its reputation.
2. On a confirmed agent, point it at an ArtexPot Class-2/3 honeypot (e.g. the
   Billing SDK or Pickled Backups vhosts). ArtexPot's C2 then achieves code
   execution inside the agent container and `c2ctl prove` verifies it.

Until a native bridge exists, the `webhookUrl` config fires a JSON POST per
canary/block event — point it at any automation (n8n, a Lambda, c2ctl wrapper)
to auto-arm the layer-2 traps when layer 1 confirms agent presence.
