#!/usr/bin/env python3
"""hp-shelld: TLS listener for callback sessions (port $SHELL_PORT, default 62311).

The first 57 bytes from a client must be a hello: 8-byte time, 16-byte nonce, origin byte,
HMAC-SHA256(link key, those 25 bytes). +-120 s, each hello accepted once, constant-time compare.

  * no valid hello                       -> NOTHING is ever sent; held silently ~20 s, closed
                                            (state probe)
  * valid hello, peer NOT on the auto-run list
                                         -> recorded (state seen); nothing sent, closed.
  * valid hello, peer on the auto-run list (default: every source, see `hpctl auto`)
                                         -> grant byte, freshness proof, then the current
                                            /etc/hp-shell/commands.sh; the session then lingers
                                            for `hpctl exec` and is closed (state auto-ran).

Everything sent comes from this server at session time: commands.sh is read fresh for every
session and its exact bytes and SHA-256 go into the transcript. The client carries no commands.
"""
import asyncio
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import sys
import time

CONF = "/etc/hp-shell"
LOGDIR = "/var/log/hp-shell"
INDEX = os.path.join(LOGDIR, "sessions.jsonl")
CTL = "/run/hp-shell/ctl.sock"
CERT = os.path.join(CONF, "tls/fullchain.pem")
KEY = os.path.join(CONF, "tls/privkey.pem")
AUTO = os.path.join(CONF, "auto.list")
COMMANDS = os.path.join(CONF, "commands.sh")
LINGER = os.path.join(CONF, "linger")
PORT = int(os.environ.get("SHELL_PORT") or 62311)
HELLO = 57
WINDOW = 120
PROBE_HOLD = 20
SCRIPT_QUIET = 4            # the script is considered done after this many silent seconds
SCRIPT_MAX = 45
EXEC_WAIT = 20
MAX_TRANSCRIPT = 4 << 20
ORIGINS = {ord("b"): "build-backend", ord("i"): "import"}

try:
    LINK_KEY = bytes.fromhex(open(os.path.join(CONF, "link.token")).read().strip())
except Exception:  # noqa: BLE001
    LINK_KEY = b""

live = {}           # id -> Session, only while lingering
seen_hellos = {}    # hello[:24] -> expiry


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def index(rec):
    with open(INDEX, "a") as f:
        f.write(json.dumps(dict(ts=now(), **rec)) + "\n")


def auto_nets():
    nets = []
    try:
        for line in open(AUTO):
            line = line.split("#")[0].strip()
            if line:
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    except FileNotFoundError:
        pass
    return nets


def is_auto(ip):
    try:
        a = ipaddress.ip_address(ip)
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in auto_nets())


def linger_seconds():
    try:
        return max(0, min(540, int(open(LINGER).read().strip())))
    except Exception:  # noqa: BLE001
        return 120


def check_hello(h):
    """-> (ok, reason)"""
    if not LINK_KEY:
        return False, "listener has no link key"
    if len(h) != HELLO:
        return False, "short or no hello (%d bytes)" % len(h)
    good = hmac.compare_digest(hmac.new(LINK_KEY, h[:25], hashlib.sha256).digest(), h[25:])
    t = time.time()
    if not good:
        return False, "bad hello"
    if abs(t - int.from_bytes(h[:8], "big")) > WINDOW:
        return False, "expired hello"
    for k in [k for k, exp in seen_hellos.items() if exp < t]:
        del seen_hellos[k]
    if h[:24] in seen_hellos:
        return False, "replayed hello"
    seen_hellos[h[:24]] = t + 2 * WINDOW + 5
    return True, ""


class Session:
    def __init__(self, sid, ip, reader, writer, path):
        self.id, self.ip, self.reader, self.writer = sid, ip, reader, writer
        self.log = open(path, "ab", buffering=0)
        self.size = 0
        self.buf = b""
        self.eof = False
        self.last = time.time()
        self.lock = asyncio.Lock()
        self.pump = asyncio.ensure_future(self._pump())

    def note(self, text):
        self.log.write(("\n[%s] %s\n" % (now(), text)).encode())

    async def _pump(self):
        try:
            while True:
                b = await self.reader.read(65536)
                if not b:
                    break
                if self.size < MAX_TRANSCRIPT:
                    self.log.write(b[: MAX_TRANSCRIPT - self.size])
                self.size += len(b)
                self.buf = (self.buf + b)[-65536:]
                self.last = time.time()
        except (ConnectionError, ssl.SSLError, OSError):
            pass
        self.eof = True

    async def send(self, label, data):
        self.note("%s: %d bytes, sha256 %s, sent verbatim:" % (label, len(data), hashlib.sha256(data).hexdigest()))
        self.log.write(data)
        self.note("---- output ----")
        self.last = time.time()
        self.writer.write(data)
        await self.writer.drain()

    async def quiet(self, quiet_for, at_most):
        end = time.time() + at_most
        while not self.eof and time.time() < end and time.time() - self.last < quiet_for:
            await asyncio.sleep(0.2)

    async def exec(self, command):
        async with self.lock:
            if self.eof:
                return None
            self.buf = b""
            await self.send("operator command (hpctl exec)", command.encode() + b"\n")
            await self.quiet(1.5, EXEC_WAIT)
            return self.buf.decode("utf-8", "replace")


async def serve(reader, writer):
    peer = writer.get_extra_info("peername")
    ip = peer[0][7:] if peer[0].startswith("::ffff:") else peer[0]
    sid = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    start = now()
    base = dict(id=sid, peer=ip, port=peer[1], start=start)
    hello = b""
    try:
        async with asyncio.timeout(8):
            hello = await reader.readexactly(HELLO)
    except asyncio.IncompleteReadError as e:
        hello = e.partial
    except Exception:  # noqa: BLE001
        pass
    ok, reason = check_hello(hello)
    if not ok:
        index(dict(base, state="probe", reason=reason))
        try:                        # say nothing, look like a service that is waiting
            async with asyncio.timeout(PROBE_HOLD):
                while await reader.read(65536):
                    pass
        except Exception:  # noqa: BLE001
            pass
        return
    origin = ORIGINS.get(hello[24], "?")
    if not is_auto(ip):
        index(dict(base, state="seen", origin=origin))
        return
    path = os.path.join(LOGDIR, sid + ".log")
    base.update(origin=origin, transcript=path)
    index(dict(base, state="open"))
    s = Session(sid, ip, reader, writer, path)
    proof = {}
    try:
        s.note("session %s peer %s:%s origin=%s mode=auto" % (sid, ip, peer[1], origin))
        writer.write(b"\x01")
        await writer.drain()
        # freshness proof: the client computes over a value that did not exist before this session
        nonce = secrets.token_hex(16)
        expected = hashlib.sha256(nonce.encode()).hexdigest()
        await s.send("freshness proof (nonce %s, expected sha256 %s)" % (nonce, expected),
                     ("printf '%%s' %s | sha256sum; date -u +%%s%%N\n" % nonce).encode())
        await s.quiet(1.0, 10)
        matched = expected.encode() in s.buf
        proof = dict(nonce=nonce, expected=expected, matched=matched)
        s.note("freshness proof: digest %s" % ("MATCHED" if matched else "NOT returned"))
        try:
            script = open(COMMANDS, "rb").read()
        except OSError:
            script = b""
        if script and not script.endswith(b"\n"):
            script += b"\n"
        base.update(script_sha256=hashlib.sha256(script).hexdigest(), script_bytes=len(script))
        await s.send("command script %s" % COMMANDS, script)
        await s.quiet(SCRIPT_QUIET, SCRIPT_MAX)
        linger = linger_seconds()
        s.note("script finished; session stays open %d s for `hpctl exec %s`" % (linger, sid))
        index(dict(base, state="open", proof=proof, linger=linger))
        live[sid] = s
        end = time.time() + linger
        while not s.eof and time.time() < end:
            await asyncio.sleep(0.5)
        live.pop(sid, None)
        async with s.lock:
            if not s.eof:
                s.note("linger over; closing")
                writer.write(b"exit\n")
                await writer.drain()
                await s.quiet(1.0, 5)
        s.note("---- end of session (%d bytes received) ----" % s.size)
        index(dict(base, state="auto-ran", proof=proof))
    except Exception as e:  # noqa: BLE001
        s.note("error: %r" % (e,))
        index(dict(base, state="expired", proof=proof, error=repr(e)))
    finally:
        live.pop(sid, None)
        s.pump.cancel()
        s.log.close()


async def on_conn(reader, writer):
    try:
        await serve(reader, writer)
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 5)
        except Exception:  # noqa: BLE001
            pass


async def on_ctl(reader, writer):
    try:
        req = json.loads((await reader.readline()).decode() or "{}")
        sid = req.get("id", "")
        match = [k for k in live if k == sid or k.endswith(sid)] if sid else []
        if req.get("op") != "exec" or not req.get("command"):
            resp = {"ok": False, "error": "bad request"}
        elif len(match) != 1:
            resp = {"ok": False, "error": "no such live session (sessions accept exec only while they linger)"
                    if not match else "ambiguous id"}
        else:
            out = await live[match[0]].exec(req["command"])
            resp = {"ok": out is not None, "id": match[0], "output": out or "", "error": "session ended"}
    except Exception as e:  # noqa: BLE001
        resp = {"ok": False, "error": repr(e)}
    writer.write((json.dumps(resp) + "\n").encode())
    await writer.drain()
    writer.close()


async def cert_watch(ctx):
    seen = os.stat(CERT).st_mtime
    while True:
        await asyncio.sleep(60)
        try:
            m = os.stat(CERT).st_mtime
            if m != seen:
                ctx.load_cert_chain(CERT, KEY)
                seen = m
                print("certificate reloaded", flush=True)
        except Exception as e:  # noqa: BLE001
            print("certificate reload failed: %r" % (e,), flush=True)


def close_stale():
    last = {}
    try:
        for line in open(INDEX):
            try:
                r = json.loads(line)
                last[r["id"]] = r
            except (ValueError, KeyError):
                pass
    except FileNotFoundError:
        return
    for r in last.values():
        if r.get("state") == "open":
            r = dict(r, state="expired", note="listener restarted")
            r.pop("ts", None)
            index(r)


async def main():
    os.makedirs(LOGDIR, exist_ok=True)
    close_stale()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    srv = await asyncio.start_server(on_conn, host="0.0.0.0", port=PORT, ssl=ctx, ssl_handshake_timeout=20)
    try:
        os.unlink(CTL)
    except FileNotFoundError:
        pass
    ctl = await asyncio.start_unix_server(on_ctl, path=CTL)
    os.chmod(CTL, 0o600)
    asyncio.ensure_future(cert_watch(ctx))
    print("listening on :%d" % PORT, flush=True)
    async with srv, ctl:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
