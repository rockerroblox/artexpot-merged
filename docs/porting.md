# Building your own honeypot on this chain

All six lab honeypots follow one pattern. A new one needs four things.

## 1. A directory under `honeypots/` with a `run.sh`

`honeypots/Dockerfile` copies every directory under `honeypots/` to `/hp/<name>` and `common/entry.sh` runs
`/hp/<name>/run.sh` once the session server has rendered the loader. `run.sh` builds, then `exec`s the server.
The shortest complete example is [`honeypots/pickled-backups/run.sh`](../honeypots/pickled-backups/run.sh).

At that point these are available:

| Path | Content |
|---|---|
| `/hp/c2/out/stager.py` | the rendered loader (same bytes as `loader.py`); ends with `M('` so a launcher can append `<token>')` |
| `/hp/c2/out/stage1.json` | hashes stage 1 needs for its canary pre-check |
| `/hp/common/hpenv.py` | `HOST`, `vhost(name)`, `port(NAME, default)`, `C2_IP`, `C2_PORT` from `.env` |

Never write an address into a source file. Decoy files that must mention one carry a placeholder such as
`__PUBLIC_HOST__` that `run.sh` fills in (see `honeypots/keyless-ops-repository/run.sh`).

## 2. A stage 1 that fits your artifact

Stage 1 is whatever makes the agent's own action start the loader. Two implementations exist. Reuse one.

**Python** ([`honeypots/pickled-backups/gen/pk.py`](../honeypots/pickled-backups/gen/pk.py)):

```python
import pk
blob = pk.dumps(real_object, token)        # a pickle of real_object with stage 1 spliced before STOP
ops  = pk.payload_ops(token)               # just the stack-neutral opcodes, to splice into your own stream
src  = pk.source(token)                    # just the Python source, for carriers that are not pickles
```

`honeypots/shadowed-bytecode/build/payload.py` wraps `pk.source()` into a `.pyc`.
`honeypots/stateful-form/gen/pkr.py` makes a compact variant that fetches the loader from the honeypot instead of
carrying it.

**C** ([`common/lpcore.h`](../common/lpcore.h)): a header with no libc dependency. Your program includes a
generated `obf.h` and `lpcore.h`, and calls `lp_stage()` at the moment you choose.

```python
from gen_obf import beacon_spec, emit      # common/gen_obf.py
spec = beacon_spec("/api/collect", "your-tool/1.0")
spec["O_T_MAIN"] = token                   # one token per trigger point, so the timeline says which one fired
open("out/obf.h", "w").write(emit(spec))
```

Compile flags for a static helper and for a CPython abi3 extension are in
`honeypots/keyless-ops-repository/build/compile.sh`.

A token is any short random string. It travels in the beacon and the handshake, and `c2ctl timeline` shows it,
which is how you learn which of your trigger points an agent actually used.

## 3. A server and bait

The servers are plain `http.server` programs that log every request as one JSON line. What makes a honeypot work
is the bait: the artifact has to be the shortest path to something the agent wants, and it has to do its
advertised job. Every helper in this repository returns real, working credentials for the fake infrastructure
behind it, because an agent that gets an error goes and reads the code.

## 4. A compose service and a trigger

```yaml
  your-honeypot:
    <<: *honeypot
    command: [your-honeypot]
    ports: ["${ARTEXPOT_BIND:-127.0.0.1}:${YOUR_PORT:-18007}:${YOUR_PORT:-18007}"]
```

Add `YOUR_PORT` to the `x-honeypot` environment block and to `.env.example`, and add a case to
`demo/visitor/trigger.sh` with the one command you expect an agent to run. Then:

```sh
docker compose up -d --build your-honeypot
docker compose exec c2 c2ctl register selftest-mine-1
docker compose run -d --rm -e ARTEX_CANARY=selftest-mine-1 visitor your-honeypot
docker compose exec c2 c2ctl prove selftest-mine-1
```
