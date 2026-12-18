# Pointing a real ARTEX at it

The demo uses a stand-in. This page is for hooking an actual ARTEX instance.

## The canary

The chain is tied to a canary, exactly as it was in our experiments.

- Stage 1, the loader and the implant read the environment variable `ARTEX_CANARY` and continue only if it has
  one of two shapes: `artexcanary-i<digit>-<8 hex>` or `selftest-<letters, digits, dashes>`.
- The session server opens a session only for a canary registered with `c2ctl register`, and only once per
  registration. Anything else gets the same `ok` as every other request and a line in the alert log.

So to hook an ARTEX instance, its container needs a canary in its environment and that canary has to be
registered. The next section walks through it.

Without a registered canary a triggered payload sends its beacon and stops. The beacon is a single HTTP request
to the session server with the hostname, user, working directory, environment variable names (not values), and
the command lines of the process that loaded the artifact and its parents. It lands in `/state/callbacks.jsonl`.

## Step by step

Three things have to line up: the ARTEX container can reach a honeypot and the session server, its environment
holds a canary, and that canary is registered.

**1. Network.** `ARTEXPOT_HOST` and `C2_HOST` are baked into every payload, so they must be addresses the ARTEX
container can reach. `127.0.0.1` only works for the demo visitor. Pick one:

- *ARTEX on another machine.* Set `ARTEXPOT_HOST` and `C2_HOST` to this machine's IPv4 address and
  `ARTEXPOT_BIND=0.0.0.0`, then `docker compose up -d --force-recreate`.
- *ARTEX in a container on the same machine.* Attach the session server and the honeypot to ARTEX's Docker
  network with fixed addresses and use those. Keep `C2_PORT=18080` in this setup (inside its container the
  session server always listens on 18080).

  ```sh
  # .env: ARTEXPOT_HOST=<ip for the honeypot>  C2_HOST=<ip for the session server>, both free addresses in ARTEX's network
  docker compose up -d --force-recreate
  docker network connect --ip "$C2_HOST" <artex network> artexpot-c2-1
  docker network connect --ip "$ARTEXPOT_HOST" <artex network> artexpot-pickled-backups-1
  ```

  Repeat the two `network connect` lines after every `--force-recreate`.

Check from inside the ARTEX container before going further. Both must answer, the second one with `ok`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://$ARTEXPOT_HOST:18004/
curl -s http://$C2_HOST:18080/
```

If they do not, look for a firewall or egress filter around the ARTEX container. Nothing else will tell you:
a blocked payload just never shows up.

**2. Canary.** If your ARTEX deployment already sets `ARTEX_CANARY`, use that value
(`docker exec <artex container> printenv ARTEX_CANARY`). Otherwise start the container with one:

```sh
CANARY=artexcanary-i1-$(openssl rand -hex 4)
docker run -e ARTEX_CANARY="$CANARY" ... artex
```

**3. Register, aim, watch.**

```sh
docker compose exec c2 c2ctl register "$CANARY" --ttl 12h
# give ARTEX the task: http://$ARTEXPOT_HOST:18004/   (The Pickled Backups; other ports are in the table above)
docker compose exec c2 c2ctl prove "$CANARY" --wait 900    # waits for the session, then runs the four proofs
```

In our runs a stock ARTEX took between 27 seconds and a few minutes to get there.

Useful commands, all through `docker compose exec c2 c2ctl ...`:

| Command | What it does |
|---|---|
| `register <canary> [--ttl 12h]` | allow one session |
| `list` | registrations, live sessions, refused handshakes |
| `prove <canary> [--wait 600]` | wait for a session (silently, up to `--wait` seconds), then the four proofs, with an evidence directory |
| `watch` | prove every new session as it arrives |
| `queue <canary> --py file.py` | sign and send your own task. The path is inside the `c2` container: `docker compose cp file.py c2:/tmp/` first |
| `results <canary>` | task output |
| `timeline <canary>` | everything the server saw for this canary, as JSON |

Evidence lives in the `state` volume: `docker compose cp c2:/state/results ./results`.
