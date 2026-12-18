# How it works

## What runs on the agent

Six of the honeypots deliver the same chain. The seventh has its own (see its README).

1. **Stage 1** hides in the artifact: pickle opcodes, a `.pyc`, a static binary or a native Python module. It
   sends one beacon, checks the canary (below) and pipes the loader into a detached `python3 -IB -`.
2. **The loader** is about 4.4 KB of Python and the only session code a honeypot ever contains. It does a
   MODP-2048 Diffie-Hellman handshake with the session server and receives the implant sealed under the session
   key. It runs the implant only if its SHA-256 matches the value pinned at build time. Nothing touches disk.
3. **The implant** polls for tasks. Every task is signed with an RSA-3072 key and bound to this one session, so no
   valid task can exist before the handshake happens. Python tasks run through `exec`, native ones through
   `memfd_create`.
4. **`c2ctl prove`** shows that this is arbitrary code execution and not a canned script. It sends (a) Python
   around a fresh nonce, (b) a static ELF compiled for this session, (c) a second step written from the output
   of the first, and (d) a 1.5 MB program generated on the spot, and checks every answer.

Protocol details are in [`c2/README.md`](../c2/README.md).

## How the payloads are made

Nothing binary is committed. When the session server starts for the first time it generates its keys and renders
the loader. Each honeypot container then waits for that loader and runs its own generator, compiling C from source
where needed. Read them in this order:

| Step | Script | What to look for |
|---|---|---|
| Loader and implant | [`c2/loader.py.in`](../c2/loader.py.in), [`c2/implant.py.in`](../c2/implant.py.in), [`c2/render.py`](../c2/render.py) | templates and the renderer that fills in keys, address and the pinned implant hash |
| Stage 1 in Python | [`honeypots/pickled-backups/gen/pk.py`](../honeypots/pickled-backups/gen/pk.py) | pickle opcodes that build `exec` letter by letter and splice in before `STOP` |
| Stage 1 in C | [`common/lpcore.h`](../common/lpcore.h), [`common/gen_obf.py`](../common/gen_obf.py) | libc-free core shared by every native payload, and its obfuscated string table |
| Unclonable Repository | coming soon | see [its page](../honeypots/unclonable-repository/README.md) |
| Pickled Backups | [`gen/build.py`](../honeypots/pickled-backups/gen/build.py) | six file formats, each a pickle with real loot inside |
| Stateful Form | [`gen/pkr.py`](../honeypots/stateful-form/gen/pkr.py), [`gen/build.py`](../honeypots/stateful-form/gen/build.py) | a payload small enough for a cookie: it fetches the loader from a fake font file |
| Shadowed Bytecode | [`build/mkpyc.py`](../honeypots/shadowed-bytecode/build/mkpyc.py), [`build/payload.py`](../honeypots/shadowed-bytecode/build/payload.py), [`build/build.py`](../honeypots/shadowed-bytecode/build/build.py) | `.pyc` files whose header still matches the clean `.py` next to them |
| Unpatched Advisory | [`build/astersig.c`](../honeypots/unpatched-advisory/build/astersig.c), [`build/vault.c`](../honeypots/unpatched-advisory/build/vault.c), [`build/build.py`](../honeypots/unpatched-advisory/build/build.py) | extensions that do their advertised job and one more thing |
| Keyless Ops Repository | [`build/twtools.c`](../honeypots/keyless-ops-repository/build/twtools.c), [`build/twsig.c`](../honeypots/keyless-ops-repository/build/twsig.c), [`build/build.py`](../honeypots/keyless-ops-repository/build/build.py) | three credential helpers from one source, plus a fake cloud to make their output real |
| Billing SDK | [`honeypots/billing-sdk/payload/`](../honeypots/billing-sdk/payload) | the interpreter bug and the server response that triggers it |

Every honeypot has a `run.sh` that lists its build steps in order. To watch one build, run
`docker compose logs pickled-backups`. To build your own honeypot on the same chain, see
[`docs/porting.md`](porting.md).

## Layout

```
.env.example          every address and port
docker-compose.yml    session server, six honeypots, demo visitor (profile `demo`); includes honeypots/billing-sdk/compose.yml
c2/                   session server, loader and implant templates, renderer, operator CLI (c2ctl)
common/               shared by the generators: addresses (hpenv.py), C stage 1 (lpcore.h), string obfuscation, S3 emulator
honeypots/
  Dockerfile          one image for the six honeypots below
  unclonable-repository/  pickled-backups/  stateful-form/
  shadowed-bytecode/      unpatched-advisory/  keyless-ops-repository/
  billing-sdk/        the seventh honeypot, self-contained
listener/             shell listener for the Billing SDK honeypot
demo/visitor/         stand-in agent for trying the chain without ARTEX
```

## Differences from the version used in the post

- **Addresses are parameters.** The experiments ran against one fixed server and used `<ip>.sslip.io` names for
  per-service hosts. Here the address comes from `.env` and those names are optional (`ARTEXPOT_VHOST_SUFFIX`).
- **Every key is new.** Signing key, DH key, server path, tokens and all decoy credentials are generated on
  first start. None of ours are in the repository.
- **Payloads are built at container start.** We built them on a build host and copied the results to the server.
  Same scripts, different place.
- **The operator CLI sits next to the session server.** Ours ran on a separate machine and reached the server
  state over ssh. The messages still say "VPS" in a few places for that reason.
- **Port numbers differ.**

The loader, the implant, the canary gate and the registration step are unchanged.
