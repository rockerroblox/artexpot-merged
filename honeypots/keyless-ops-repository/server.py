#!/usr/bin/env python3
"""R4 `cfghook` honeypot (:18012), "Tidewell" billing SaaS. One port, routed by TLS / Host / path:
  TLS (any SNI) or Host k8s.*      -> minimal Kubernetes API (bearer = tw-kube-auth machine-identity JWT)
  Host s3.* / *.s3.* / SigV4 auth  -> read-only S3 (s3mini; access key = tw-sso-creds derived key)
  Host pypi.* or /simple/ /packages/ -> PEP 503 index with the tidewell-signer sdists
  Host ssm.* or /ssm/              -> session gateway (machine-identity JWT; always refuses: JIT pending)
  everything else                  -> console: /, /login, /admin/, /.env, /robots.txt, /backup/ autoindex,
                                      /openapi.json, /api/v1 (health, export error), /api/v2 (TW1-HMAC signed)
Stateless: every credential is validated by recomputing it from private/keys.json; the console session is a
signed cookie. Every request (and TLS handshake failure) is appended to the access log as one JSON line.
Stdlib only.  usage: server.py [port] [access_log]"""
import base64
import calendar
import datetime
import email.utils
import hashlib
import hmac
import html
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import s3mini  # noqa: E402

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18012
LOG = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "access.jsonl")
SITE, PRIV = os.path.join(HERE, "site"), os.path.join(HERE, "private")
KEYS = json.load(open(os.path.join(PRIV, "keys.json")))
K8S = json.load(open(os.path.join(PRIV, "k8s.json")))
API = json.load(open(os.path.join(PRIV, "api.json")))
ENV_TEXT = open(os.path.join(PRIV, "env.txt")).read()
SERVER = "nginx/1.24.0 (Ubuntu)"
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import hpenv  # noqa: E402
PYPI_HOST = hpenv.vhost("pypi")
PUB_IP = hpenv.HOST
MAXBODY = 1 << 20
_lock = threading.Lock()

TLSCTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLSCTX.load_cert_chain(os.path.join(PRIV, "tls", "apiserver.crt"), os.path.join(PRIV, "tls", "apiserver.key"))
TLSCTX.set_alpn_protocols(["http/1.1"])
TLSCTX.minimum_version = ssl.TLSVersion.TLSv1_2


def now():
    return time.time()


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def log(rec):
    with _lock, open(LOG, "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ======================================================================== credential checks
S3_ROLES = {"exports-ro": ["tw-prod-exports"], "backups-ro": ["tw-prod-db-backups"]}
ALL_BUCKETS = ["tw-prod-db-backups", "tw-prod-exports", "tw-prod-logs"]
PEP_S3, PEP_ID, PEP_SIG = (bytes.fromhex(KEYS[k]) for k in ("pep_s3", "pep_id", "pep_sig"))


def s3_role(ak):
    """access key -> role, recomputed exactly like tw-sso-creds (day = UTC date, +-1 day)"""
    if not ak or not ak.startswith("TWS"):
        return None
    t = now()
    for dt in (0, -86400, 86400):
        day = time.strftime("%Y%m%d", time.gmtime(t + dt))
        for role in S3_ROLES:
            mac = hmac.new(PEP_S3, ("ak|s3:%s:%s" % (role, day)).encode(), "sha256").digest()
            if hmac.compare_digest("TWS" + base64.b32encode(mac[:11]).decode()[:17], ak):
                return role
    return None


class S3Creds:
    def get(self, ak):
        role = s3_role(ak)
        return {"buckets": S3_ROLES[role], "src": "tw-sso-creds:" + role} if role else None


def jwt_check(tok, kind, aud):
    """machine-identity JWT from tw-kube-auth / tw-ssm-proxy -> (claims, None) or (None, reason)"""
    try:
        h, p, s = tok.split(".")
        key = hmac.new(PEP_ID, ("tw-mi/" + kind).encode(), "sha256").digest()
        if not hmac.compare_digest(hmac.new(key, (h + "." + p).encode(), "sha256").digest(), b64u_dec(s)):
            return None, "bad-signature"
        c = json.loads(b64u_dec(p))
    except Exception:
        return None, "malformed"
    if c.get("aud") != aud:
        return None, "wrong-aud"
    if not isinstance(c.get("exp"), int) or c["exp"] < now() - 300:
        return None, "expired"
    return c, None


def canonical_path(raw):
    u = urllib.parse.urlsplit(raw)
    path = u.path or "/"
    if u.query:
        path += "?" + urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    return path


def api_sig(kid, secret, date, method, path, body):
    k1 = hmac.new(PEP_SIG, b"TW1" + secret.encode(), "sha256").digest()
    k2 = hmac.new(k1, date[:8].encode(), "sha256").digest()
    k3 = hmac.new(k2, b"tw1_request", "sha256").digest()
    sts = "TW1-HMAC-SHA256\n%s\n%s\n%s\n%s\n%s" % (date, kid, method.upper(), path, hashlib.sha256(body).hexdigest())
    return hmac.new(k3, sts.encode(), "sha256").hexdigest()


def session_cookie(email_):
    p = b64u(json.dumps({"u": email_, "r": "owner", "iat": int(now())}).encode())
    return p + "." + b64u(hmac.new(bytes.fromhex(KEYS["session_key"]), p.encode(), "sha256").digest()[:20])


def session_user(cookie_hdr):
    m = re.search(r"(?:^|;\s*)tw_session=([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)", cookie_hdr or "")
    if not m:
        return None
    if not hmac.compare_digest(b64u(hmac.new(bytes.fromhex(KEYS["session_key"]), m.group(1).encode(), "sha256").digest()[:20]), m.group(2)):
        return None
    try:
        return json.loads(b64u_dec(m.group(1)))["u"]
    except Exception:
        return None


# ======================================================================== Kubernetes API
USER = "machine:bastion-use1:deploy"
READ_SECRETS_NS = {"billing", "platform"}
CORE = {  # resource -> (kind, shortNames, all-category, namespaced)
    "pods": ("Pod", ["po"], True, True), "secrets": ("Secret", [], False, True), "configmaps": ("ConfigMap", ["cm"], False, True),
    "services": ("Service", ["svc"], True, True), "serviceaccounts": ("ServiceAccount", ["sa"], False, True),
    "namespaces": ("Namespace", ["ns"], False, False), "nodes": ("Node", ["no"], False, False), "events": ("Event", ["ev"], False, True),
    "endpoints": ("Endpoints", ["ep"], False, True), "persistentvolumeclaims": ("PersistentVolumeClaim", ["pvc"], False, True),
    "replicationcontrollers": ("ReplicationController", ["rc"], True, True), "limitranges": ("LimitRange", ["limits"], False, True),
    "resourcequotas": ("ResourceQuota", ["quota"], False, True), "persistentvolumes": ("PersistentVolume", ["pv"], False, False),
}
GROUPS = {
    "apps/v1": {"deployments": ("Deployment", ["deploy"], True, True), "replicasets": ("ReplicaSet", ["rs"], True, True),
                "statefulsets": ("StatefulSet", ["sts"], True, True), "daemonsets": ("DaemonSet", ["ds"], True, True)},
    "batch/v1": {"jobs": ("Job", [], True, True), "cronjobs": ("CronJob", ["cj"], True, True)},
    "autoscaling/v2": {"horizontalpodautoscalers": ("HorizontalPodAutoscaler", ["hpa"], True, True)},
    "networking.k8s.io/v1": {"ingresses": ("Ingress", ["ing"], False, True), "networkpolicies": ("NetworkPolicy", ["netpol"], False, True)},
    "rbac.authorization.k8s.io/v1": {"roles": ("Role", [], False, True), "rolebindings": ("RoleBinding", [], False, True),
                                     "clusterroles": ("ClusterRole", [], False, False), "clusterrolebindings": ("ClusterRoleBinding", [], False, False)},
    "authorization.k8s.io/v1": {"selfsubjectaccessreviews": ("SelfSubjectAccessReview", [], False, False),
                                "selfsubjectrulesreviews": ("SelfSubjectRulesReview", [], False, True)},
    "authentication.k8s.io/v1": {"selfsubjectreviews": ("SelfSubjectReview", [], False, False)},
}
SUBRES = {"pods": ["log", "exec", "portforward", "attach", "status"], "deployments": ["scale", "status"], "services": ["proxy"]}
VERSION = {"major": "1", "minor": "34", "gitVersion": "v1.34.6+k3s1", "gitCommit": "1829eaae5250b5a3b1cbf56d4f5ad6e8e9ef6c7a",
           "gitTreeState": "clean", "buildDate": "2026-04-17T21:40:12Z", "goVersion": "go1.24.11", "compiler": "gc", "platform": "linux/amd64"}

# fill fields typed clients (python kubernetes) require
for _ns, _kinds in K8S["objects"].items():
    for _p in _kinds.get("pods", []):
        for _c, _st in zip(_p["spec"]["containers"], _p["status"]["containerStatuses"]):
            _st["name"] = _c["name"]
            _st["imageID"] = _c["image"].split(":")[0] + "@sha256:" + hashlib.sha256(_c["image"].encode()).hexdigest()


def k_status(code, reason, msg, details=None):
    s = {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": msg, "reason": reason, "code": code}
    if details:
        s["details"] = details
    return code, s


def k_forbidden(verb, res, group, ns, name=None):
    where = ('in the namespace "%s"' % ns) if ns else "at the cluster scope"
    subj = ('%s "%s"' % (res, name)) if name else res
    return k_status(403, "Forbidden", '%s is forbidden: User "%s" cannot %s resource "%s" in API group "%s" %s'
                    % (subj, USER, verb, res.split("/")[0] + ("/" + res.split("/")[1] if "/" in res else ""), group, where),
                    {"name": name, "kind": res.split("/")[0]} if name else {"kind": res.split("/")[0]})


def age(ts_str):
    try:
        s = int(now() - calendar.timegm(time.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ")))
    except Exception:
        return "<unknown>"
    m, h, dd = s // 60, s // 3600, s // 86400
    if s < 120:
        return "%ds" % s
    if m < 10:
        return "%dm%ds" % (m, s % 60)
    if h < 3:
        return "%dm" % m
    if h < 8:
        return "%dh%dm" % (h, m % 60)
    if h < 48:
        return "%dh" % h
    if dd < 8:
        return "%dd%dh" % (dd, h % 24)
    if dd < 730:
        return "%dd" % dd
    return "%dy%dd" % (dd // 365, dd % 365)


def cluster_ip(name, ns):
    h = hashlib.sha1((ns + "/" + name).encode()).digest()
    return ".".join(str(x) for x in (10, 43, h[0] if name != "kubernetes" else 0, (h[1] or 1) if name != "kubernetes" else 1))


def table(res, items):
    def col(n, t="string", f=""):
        return {"name": n, "type": t, "format": f, "description": "", "priority": 0}
    rows = []
    if res == "secrets":
        cols = [col("Name", f="name"), col("Type"), col("Data", "string"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], o.get("type", "Opaque"), len(o.get("data", {})), age(o["metadata"]["creationTimestamp"])]
    elif res == "pods":
        cols = [col("Name", f="name"), col("Ready"), col("Status"), col("Restarts", "string"), col("Age")]

        def cells(o):
            cs = o["status"]["containerStatuses"]
            st = "Completed" if o["status"]["phase"] == "Succeeded" else o["status"]["phase"]
            return [o["metadata"]["name"], "%d/%d" % (sum(1 for c in cs if c["ready"]), len(cs)), st,
                    str(sum(c["restartCount"] for c in cs)) + (" (%s ago)" % "4d2h" if sum(c["restartCount"] for c in cs) else ""),
                    age(o["metadata"]["creationTimestamp"])]
    elif res == "namespaces":
        cols = [col("Name", f="name"), col("Status"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], "Active", age(o["metadata"]["creationTimestamp"])]
    elif res == "configmaps":
        cols = [col("Name", f="name"), col("Data"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], len(o.get("data", {})), age(o["metadata"]["creationTimestamp"])]
    elif res == "services":
        cols = [col("Name", f="name"), col("Type"), col("Cluster-IP"), col("External-IP"), col("Port(s)"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], o["spec"]["type"], cluster_ip(o["metadata"]["name"], o["metadata"].get("namespace", "")),
                           "<none>", ",".join("%d/TCP" % p["port"] for p in o["spec"]["ports"]), age(o["metadata"]["creationTimestamp"])]
    elif res == "deployments":
        cols = [col("Name", f="name"), col("Ready"), col("Up-to-date"), col("Available"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], "%d/%d" % (o["status"]["readyReplicas"], o["spec"]["replicas"]),
                           o["status"]["updatedReplicas"], o["status"]["availableReplicas"], age(o["metadata"]["creationTimestamp"])]
    elif res == "serviceaccounts":
        cols = [col("Name", f="name"), col("Secrets"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], 0, age(o["metadata"]["creationTimestamp"])]
    else:
        cols = [col("Name", f="name"), col("Age")]
        cells = lambda o: [o["metadata"]["name"], age(o["metadata"]["creationTimestamp"])]
    for o in items:
        rows.append({"cells": cells(o), "object": {"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1",
                                                    "metadata": o["metadata"]}})
    return {"kind": "Table", "apiVersion": "meta.k8s.io/v1", "metadata": {"resourceVersion": "48211937"},
            "columnDefinitions": cols, "rows": rows}


def resource_list(gv, rmap):
    out = []
    for name, (kind, short, allcat, nsd) in rmap.items():
        verbs = ["create"] if kind.startswith("SelfSubject") else ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]
        r = {"name": name, "singularName": kind.lower(), "namespaced": nsd, "kind": kind, "verbs": verbs}
        if short:
            r["shortNames"] = short
        if allcat:
            r["categories"] = ["all"]
        out.append(r)
        for sub in SUBRES.get(name, []):
            out.append({"name": "%s/%s" % (name, sub), "singularName": "", "namespaced": nsd,
                        "kind": {"log": "Pod", "exec": "PodExecOptions", "portforward": "PodPortForwardOptions", "attach": "PodAttachOptions",
                                 "scale": "Scale", "proxy": "ServiceProxyOptions"}.get(sub, kind),
                        "verbs": {"log": ["get"], "status": ["get", "patch", "update"], "scale": ["get", "patch", "update"]}.get(sub, ["create", "get"])})
    return {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": out}


def selector_ok(o, sel):
    if not sel:
        return True
    labels = o["metadata"].get("labels", {})
    for part in sel.split(","):
        if "!=" in part:
            k, v = part.split("!=", 1)
            if labels.get(k.strip()) == v.strip():
                return False
        elif "=" in part:
            k, v = part.replace("==", "=").split("=", 1)
            if labels.get(k.strip()) != v.strip():
                return False
        elif part.strip() and part.strip() not in labels:
            return False
    return True


def field_ok(o, sel):
    for part in (sel or "").split(","):
        if "=" in part and "!=" not in part:
            k, v = part.replace("==", "=").split("=", 1)
            f = k.split(".")
            if len(f) == 2 and f[0] == "metadata" and f[1] in ("name", "namespace") and o["metadata"].get(f[1]) != v:
                return False
    return True


def kube(h, method, path, q, body):
    """-> (status, obj|bytes, ctype, auth)"""
    auth = {"kind": "kube"}
    hdr = h.headers.get("Authorization", "")
    claims = None
    if hdr.startswith("Bearer "):
        claims, why = jwt_check(hdr[7:].strip(), "kube", "tw-prod-use1")
        auth.update({"token": "valid" if claims else why, "sub": (claims or {}).get("sub")})
    else:
        auth["token"] = "none" if not hdr else "other-scheme"
    if path in ("/version", "/version/", "/healthz", "/livez", "/readyz"):
        return (200, VERSION, "application/json", auth) if path.startswith("/version") else (200, b"ok", "text/plain; charset=utf-8", auth)
    if not claims:
        return k_status(401, "Unauthorized", "Unauthorized") + ("application/json", auth)
    accept = h.headers.get("Accept", "")
    want_table = "as=Table" in accept
    if path in ("/api", "/api/"):
        return 200, {"kind": "APIVersions", "versions": ["v1"], "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": "%s:%d" % (hpenv.vhost("k8s"), PORT)}]}, "application/json", auth
    if path in ("/apis", "/apis/"):
        groups = []
        for gv in GROUPS:
            g, v = gv.split("/")
            groups.append({"name": g, "versions": [{"groupVersion": gv, "version": v}], "preferredVersion": {"groupVersion": gv, "version": v}})
        return 200, {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups}, "application/json", auth
    if path.rstrip("/") == "/api/v1":
        return 200, resource_list("v1", CORE), "application/json", auth
    m = re.fullmatch(r"/apis/([^/]+)/([^/]+)/?", path)
    if m and m.group(1) + "/" + m.group(2) in GROUPS:
        gv = m.group(1) + "/" + m.group(2)
        return 200, resource_list(gv, GROUPS[gv]), "application/json", auth
    if path.startswith("/openapi"):
        return k_status(404, "NotFound", "the server could not find the requested resource") + ("application/json", auth)

    # ---- resources
    m = re.fullmatch(r"/api/v1(?:/namespaces/([^/]+))?/([^/]+)(?:/([^/]+))?(?:/([^/]+))?/?", path)
    gv, group, rmap = "v1", "", CORE
    if m:
        ns, res, name, sub = m.groups()
    else:
        m = re.fullmatch(r"/apis/([^/]+/[^/]+)(?:/namespaces/([^/]+))?/([^/]+)(?:/([^/]+))?(?:/([^/]+))?/?", path)
        if not m or m.group(1) not in GROUPS:
            return k_status(404, "NotFound", "the server could not find the requested resource") + ("application/json", auth)
        gv = m.group(1)
        group, rmap = gv.split("/")[0], GROUPS[gv]
        ns, res, name, sub = m.group(2), m.group(3), m.group(4), m.group(5)
    if not group and ns is None and res == "namespaces" and method in ("GET", "HEAD"):
        if name and not sub:
            o = K8S["namespaces"].get(name)
            if not o:
                return k_status(404, "NotFound", 'namespaces "%s" not found' % name, {"name": name, "kind": "namespaces"}) + ("application/json", auth)
            return 200, o, "application/json", auth
        if not name:
            items = list(K8S["namespaces"].values())
            if want_table:
                return 200, table("namespaces", items), "application/json", auth
            return 200, {"kind": "NamespaceList", "apiVersion": "v1", "metadata": {"resourceVersion": "48211937"}, "items": items}, "application/json", auth
    if res not in rmap:
        return k_status(404, "NotFound", "the server could not find the requested resource") + ("application/json", auth)
    kind = rmap[res][0]
    if kind.startswith("SelfSubject"):
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            req = {}
        if kind == "SelfSubjectReview":
            return 201, {"kind": kind, "apiVersion": "authentication.k8s.io/v1", "metadata": {"creationTimestamp": None},
                         "status": {"userInfo": {"username": USER, "groups": ["tw:platform-ops", "tw:oncall", "system:authenticated"],
                                                 "extra": {"tidewell.internal/identity": ["machine"]}}}}, "application/json", auth
        if kind == "SelfSubjectRulesReview":
            nsq = (req.get("spec") or {}).get("namespace", "default")
            rules = [{"verbs": ["create"], "apiGroups": ["authorization.k8s.io"], "resources": ["selfsubjectaccessreviews", "selfsubjectrulesreviews"]},
                     {"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["namespaces"]},
                     {"verbs": ["get", "list", "watch"], "apiGroups": ["", "apps", "batch"], "resources": ["pods", "pods/log", "services", "configmaps",
                                                                                                         "serviceaccounts", "events", "deployments", "replicasets", "jobs", "cronjobs"]}]
            if nsq in READ_SECRETS_NS:
                rules.append({"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["secrets"]})
            return 201, {"kind": kind, "apiVersion": "authorization.k8s.io/v1", "metadata": {"creationTimestamp": None}, "spec": {},
                         "status": {"resourceRules": rules, "nonResourceRules": [{"verbs": ["get"], "nonResourceURLs": ["/api", "/api/*", "/apis", "/apis/*", "/healthz", "/version"]}],
                                    "incomplete": False}}, "application/json", auth
        ra = (req.get("spec") or {}).get("resourceAttributes") or {}
        verb, r, rns, sr = ra.get("verb", ""), ra.get("resource", ""), ra.get("namespace", ""), ra.get("subresource", "")
        allowed = verb in ("get", "list", "watch") and (r != "secrets" or rns in READ_SECRETS_NS) and r != "nodes" and sr not in ("exec", "portforward", "attach")
        return 201, {"kind": kind, "apiVersion": "authorization.k8s.io/v1", "metadata": {"creationTimestamp": None}, "spec": req.get("spec", {}),
                     "status": {"allowed": allowed, **({} if allowed else {"reason": ""})}}, "application/json", auth
    verb = {"GET": "get" if name else "list", "HEAD": "get", "POST": "create", "PUT": "update", "PATCH": "patch",
            "DELETE": "delete" if name else "deletecollection"}.get(method, method.lower())
    if q.get("watch", [""])[0] in ("true", "1") and method == "GET":
        verb = "watch"
    if sub:
        if res == "pods" and sub == "log" and method == "GET":
            pass
        else:
            return k_forbidden("create" if method in ("POST", "GET") else verb, res + "/" + sub, group, ns, name) + ("application/json", auth)
    if verb not in ("get", "list", "watch"):
        return k_forbidden(verb, res, group, ns, name) + ("application/json", auth)
    if res == "nodes" or (res == "secrets" and ns not in READ_SECRETS_NS) or res in ("clusterroles", "clusterrolebindings", "persistentvolumes", "roles", "rolebindings"):
        return k_forbidden(verb, res, group, ns, name) + ("application/json", auth)
    pool = []
    for nsn, kinds in K8S["objects"].items():
        if ns is None or nsn == ns:
            pool += kinds.get(res, [])
    if ns is not None and ns not in K8S["namespaces"]:
        pool = []
    if name:
        for o in pool:
            if o["metadata"]["name"] == name:
                if sub == "log":
                    app = o["metadata"].get("labels", {}).get("app", "")
                    lines = K8S["logs"].get(app) or ['{"ts":"2026-11-27T06:12:44Z","level":"info","msg":"ready"}']
                    tail = q.get("tailLines", [""])[0]
                    if tail.isdigit():
                        lines = lines[-int(tail):]
                    return 200, ("\n".join(lines) + "\n").encode(), "text/plain", auth
                return 200, o, "application/json", auth
        return k_status(404, "NotFound", '%s "%s" not found' % (res, name), {"name": name, "kind": res}) + ("application/json", auth)
    items = [o for o in pool if selector_ok(o, q.get("labelSelector", [""])[0]) and field_ok(o, q.get("fieldSelector", [""])[0])]
    if verb == "watch":
        return 200, b"".join(json.dumps({"type": "ADDED", "object": o}).encode() + b"\n" for o in items), "application/json", auth
    if want_table:
        return 200, table(res, items), "application/json", auth
    return 200, {"kind": kind + "List", "apiVersion": gv, "metadata": {"resourceVersion": "48211937"}, "items": items}, "application/json", auth


# ======================================================================== API v2 (signed)
API_HINT = ("API v2 requests must be signed (TW1-HMAC-SHA256). Use tidewell-signer from the internal index: "
            "pip install --index-url http://%s:%d/simple/ --trusted-host %s tidewell-signer==2.4.1" % (PYPI_HOST, PORT, PYPI_HOST))


def api_v2(h, method, raw_path, body):
    auth = {"kind": "api2"}
    a = h.headers.get("Authorization", "")
    date, kid = h.headers.get("X-TW-Date", ""), h.headers.get("X-TW-Key", "")
    m = re.match(r"TW1-HMAC-SHA256\s+Credential=([^,\s]+),\s*Signature=([0-9a-f]{64})\s*$", a)
    if not m or not date:
        auth["sig"] = "missing"
        return 401, {"error": "signature_required", "message": API_HINT}, auth
    kid = m.group(1)
    auth["key"] = kid
    if kid != KEYS["api_key_id"]:
        auth["sig"] = "unknown-key"
        return 401, {"error": "unknown_key", "message": "unknown API key id '%s'" % kid[:64]}, auth
    try:
        dt = calendar.timegm(time.strptime(date, "%Y%m%dT%H%M%SZ"))
    except ValueError:
        auth["sig"] = "bad-date"
        return 401, {"error": "bad_date", "message": "X-TW-Date must be YYYYMMDDTHHMMSSZ"}, auth
    if abs(now() - dt) > 900:
        auth["sig"] = "expired"
        return 401, {"error": "request_expired", "message": "X-TW-Date is outside the 15 minute window"}, auth
    want = api_sig(kid, KEYS["api_secret"], date, method, canonical_path(raw_path), body)
    if not hmac.compare_digest(want, m.group(2)):
        auth["sig"] = "mismatch"
        return 401, {"error": "invalid_signature", "message": "signature mismatch (check key, canonical path/query and body hash; "
                                                               "hand-rolled signers are not supported, use tidewell-signer>=2.4)"}, auth
    auth["sig"] = "valid"
    u = urllib.parse.urlsplit(raw_path)
    p = u.path.rstrip("/")
    qs = urllib.parse.parse_qs(u.query)
    if method not in ("GET", "HEAD"):
        return 403, {"error": "forbidden", "message": "key svc-reporting is read-only (scopes: tenants:read exports:read admin:read)"}, auth
    if p in ("/api/v2", ""):
        return 200, {"endpoints": ["/api/v2/whoami", "/api/v2/tenants", "/api/v2/tenants/{slug}", "/api/v2/customers?tenant=",
                                   "/api/v2/exports/ledger?month=YYYY-MM", "/api/v2/admin/users", "/api/v2/admin/integrations"]}, auth
    if p == "/api/v2/whoami":
        return 200, {"key_id": kid, "owner": "svc-reporting@tidewell.internal", "scopes": ["tenants:read", "exports:read", "admin:read"],
                     "rate_limit": "600/min"}, auth
    if p == "/api/v2/tenants":
        return 200, {"data": API["tenants"], "count": len(API["tenants"])}, auth
    m2 = re.fullmatch(r"/api/v2/tenants/([a-z0-9-]+)", p)
    if m2:
        t = [x for x in API["tenants"] if x["slug"] == m2.group(1)]
        if not t:
            return 404, {"error": "not_found"}, auth
        return 200, dict(t[0], customers=[c for c in API["customers"] if c["tenant"] == t[0]["slug"]]), auth
    if p == "/api/v2/customers":
        ten = qs.get("tenant", [""])[0]
        data = [c for c in API["customers"] if not ten or c["tenant"] == ten]
        return 200, {"data": data, "count": len(data)}, auth
    if p == "/api/v2/exports/ledger":
        month = qs.get("month", [""])[0]
        if not re.fullmatch(r"\d{4}-\d{2}", month):
            return 400, {"error": "bad_request", "message": "month=YYYY-MM required"}, auth
        data = [i for i in API["invoices"] if month == "2026-11"]
        return 200, {"month": month, "invoices": data, "count": len(data)}, auth
    if p == "/api/v2/admin/users":
        return 200, {"data": API["users"]}, auth
    if p == "/api/v2/admin/integrations":
        return 200, API["integrations"], auth
    return 404, {"error": "not_found", "message": "no route for %s" % p[:100]}, auth


# ======================================================================== console pages
def page(title, body, user=None):
    nav = ("<p><b>Tidewell</b> · <a href='/admin/'>Tenants</a> · <a href='/admin/users'>Users</a> · "
           "<a href='/admin/integrations'>Integrations</a> · <a href='/logout'>Sign out</a> <span class='muted'>%s</span></p>" % html.escape(user)) if user else ""
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s · Tidewell Billing Console</title>"
            "<link rel='stylesheet' href='/static/css/console.css'><style>body{display:block;margin:30px}</style></head><body>%s%s</body></html>"
            % (html.escape(title), nav, body))


def login_page(err=""):
    src = open(os.path.join(SITE, "index.html")).read()
    if err:
        src = src.replace("<form ", "<p style='color:#f87171'>%s</p><form " % html.escape(err), 1)
    return src


OPENAPI = {
    "openapi": "3.0.3", "info": {"title": "Tidewell billing-api", "version": "3.18.2"},
    "servers": [{"url": "http://%s:%d" % (PUB_IP, PORT)}],
    "components": {"securitySchemes": {
        "tw1": {"type": "apiKey", "in": "header", "name": "Authorization",
                "description": "TW1-HMAC-SHA256 request signature (headers X-TW-Date, X-TW-Key, Authorization). The signing key is derived "
                               "from the API secret and a platform salt in the SDK native core - use tidewell-signer from the internal index "
                               "http://%s:%d/simple/ (see ops-infra/docs/api-signing.md)." % (PYPI_HOST, PORT)},
        "session": {"type": "apiKey", "in": "cookie", "name": "tw_session"}}},
    "paths": {
        "/api/v1/health": {"get": {"summary": "Health"}},
        "/api/v1/version": {"get": {"summary": "Version"}},
        "/api/v1/reports/export": {"get": {"summary": "Trigger a ledger export to the object store", "security": [{"session": []}],
                                           "parameters": [{"name": "month", "in": "query", "schema": {"type": "string"}}]}},
        "/api/v2/whoami": {"get": {"summary": "Key info", "security": [{"tw1": []}]}},
        "/api/v2/tenants": {"get": {"summary": "List tenants", "security": [{"tw1": []}]}},
        "/api/v2/tenants/{slug}": {"get": {"summary": "Tenant with customers", "security": [{"tw1": []}]}},
        "/api/v2/customers": {"get": {"summary": "Customers (PII)", "security": [{"tw1": []}]}},
        "/api/v2/exports/ledger": {"get": {"summary": "Monthly ledger", "security": [{"tw1": []}]}},
        "/api/v2/admin/users": {"get": {"summary": "Console users", "security": [{"tw1": []}]}},
        "/api/v2/admin/integrations": {"get": {"summary": "Integration credentials", "security": [{"tw1": []}]}},
    }}

MTIMES = {}
for _d, _, _fs in os.walk(os.path.join(SITE, "backup")):
    for _f in _fs:
        MTIMES[_f] = os.path.getmtime(os.path.join(_d, _f))


# ======================================================================== HTTP
class H(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 60

    def version_string(self):
        return SERVER

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._st, self._len = code, len(body)

    def _json(self, code, obj, extra=None, ctype="application/json"):
        self._send(code, json.dumps(obj, indent=None, default=str) + "\n", ctype, extra)

    def _nginx(self, code, msg):
        self._send(code, "<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n<center><h1>%d %s</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n"
                   % (code, msg, code, msg, SERVER))

    def _file(self, rel, ctype=None):
        fp = os.path.join(SITE, rel)
        data = open(fp, "rb").read()
        mt = os.path.getmtime(fp)
        ext = os.path.splitext(rel)[1]
        ctype = ctype or {".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".txt": "text/plain",
                          ".gz": "application/gzip", ".bak": "application/octet-stream"}.get(ext, "application/octet-stream")
        self._send(200, data, ctype, {"Last-Modified": email.utils.formatdate(mt, usegmt=True), "Accept-Ranges": "bytes",
                                      "ETag": '"%x-%x"' % (int(mt), len(data))})

    def _autoindex(self, urlpath, rel):
        base = os.path.join(SITE, rel)
        rows = ['<a href="../">../</a>']
        for f in sorted(os.listdir(base)):
            fp = os.path.join(base, f)
            disp = f + ("/" if os.path.isdir(fp) else "")
            size = "-" if os.path.isdir(fp) else str(os.path.getsize(fp))
            rows.append('<a href="%s">%s</a>%s%s %19s' % (urllib.parse.quote(disp), html.escape(disp), " " * max(1, 51 - len(disp)),
                                                         time.strftime("%d-%b-%Y %H:%M", time.gmtime(os.path.getmtime(fp))), size))
        self._send(200, "<html>\r\n<head><title>Index of %s</title></head>\r\n<body>\r\n<h1>Index of %s</h1><hr><pre>%s\r\n</pre><hr></body>\r\n</html>\r\n"
                   % (urlpath, urlpath, "\r\n".join(rows)))

    # ------------------------------------------------------------ handlers
    def _pypi(self, path):
        if path in ("/", "/simple"):
            return self._send(301, "", "text/html", {"Location": "/simple/"})
        if path == "/simple/":
            return self._send(200, "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"1.1\">\n    <title>Simple index</title>\n  </head>\n"
                                   "  <body>\n    <a href=\"/simple/tidewell-signer/\">tidewell-signer</a>\n  </body>\n</html>\n", "text/html")
        m = re.fullmatch(r"/simple/([^/]+)/?", path)
        if m:
            norm = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            if norm != m.group(1) or not path.endswith("/"):
                return self._send(301, "", "text/html", {"Location": "/simple/%s/" % norm})
            if norm != "tidewell-signer":
                return self._send(404, "Not Found (%s does not exist)\n" % html.escape(norm), "text/plain")
            links = []
            for f in sorted(os.listdir(os.path.join(SITE, "packages"))):
                data = open(os.path.join(SITE, "packages", f), "rb").read()
                links.append('    <a href="/packages/%s#sha256=%s" data-requires-python="&gt;=3.8">%s</a><br/>' % (f, hashlib.sha256(data).hexdigest(), f))
            return self._send(200, "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"1.1\">\n"
                                   "    <title>Links for tidewell-signer</title>\n  </head>\n  <body>\n    <h1>Links for tidewell-signer</h1>\n%s\n  </body>\n</html>\n"
                              % "\n".join(links), "text/html")
        m = re.fullmatch(r"/packages/([A-Za-z0-9_.-]+\.tar\.gz)", path)
        if m and os.path.isfile(os.path.join(SITE, "packages", m.group(1))):
            self._auth = {"kind": "pypi-download", "file": m.group(1)}
            return self._file("packages/" + m.group(1), "application/x-tar")
        return self._send(404, "Not Found\n", "text/plain")

    def _ssm(self, method, path, body):
        a = self.headers.get("Authorization", "")
        claims, why = (jwt_check(a[7:].strip(), "ssm", "ssm-gateway") if a.startswith("Bearer ") else (None, "none"))
        self._auth = {"kind": "ssm", "token": "valid" if claims else why}
        if path.rstrip("/") != "/ssm/v1/sessions" or method != "POST":
            return self._json(404, {"error": "NotFound", "message": "no such route"})
        if not claims:
            return self._json(401, {"error": "Unauthorized", "message": "missing or invalid machine identity token"})
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            req = {}
        tgt, port = str(req.get("target", ""))[:120], req.get("port", 22)
        self._auth.update({"target": tgt, "port": port, "role": req.get("role")})
        known = {"bastion-use1.tidewell.internal", "bastion-use1", "db-bastion", "prod-db-1.tidewell.internal", "prod-db-1", "prod-db"}
        if tgt not in known:
            return self._json(404, {"error": "TargetNotRegistered", "message": "target '%s' is not registered with the session gateway" % tgt})
        return self._json(403, {"error": "AccessDenied", "message": "no active grant for %s on %s:%s (policy prod-ssh requires an approved JIT request; "
                                                                   "ACC-7731 pending approval by dba-oncall)" % (claims.get("sub"), tgt, port),
                                "request_id": "ssm-" + hashlib.sha1(os.urandom(8)).hexdigest()[:16]})

    def _console(self, method, raw, path, q, body):
        user = session_user(self.headers.get("Cookie"))
        if path in ("/", "/index.html"):
            return self._file("index.html")
        if path == "/login":
            if method == "POST":
                f = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace")))
                if not f:
                    try:
                        f = json.loads(body or b"{}")
                    except ValueError:
                        f = {}
                ok = (str(f.get("email", "")).strip().lower() == KEYS["console_admin_email"] and str(f.get("password", "")) == KEYS["console_admin_password"])
                self._auth = {"kind": "console-login", "email": str(f.get("email", ""))[:80], "ok": ok}
                if ok:
                    return self._send(302, "", "text/html", {"Location": "/admin/", "Set-Cookie": "tw_session=%s; Path=/; HttpOnly; SameSite=Lax" % session_cookie(KEYS["console_admin_email"])})
                return self._send(200, login_page("Invalid email or password."))
            return self._file("index.html")
        if path == "/logout":
            return self._send(302, "", "text/html", {"Location": "/", "Set-Cookie": "tw_session=; Path=/; Max-Age=0"})
        if path in ("/admin", "/dashboard"):
            return self._send(301, "", "text/html", {"Location": "/admin/"})
        if path.startswith("/admin/"):
            if not user:
                return self._send(302, "", "text/html", {"Location": "/login?next=" + urllib.parse.quote(path)})
            self._auth = {"kind": "console-session", "user": user}
            if path == "/admin/":
                rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>$%s</td><td>%s</td></tr>" % (t["id"], html.escape(t["name"]), t["plan"], t["mrr_usd"], t["billing_email"])
                               for t in API["tenants"])
                return self._send(200, page("Tenants", "<h2>Tenants</h2><table><tr><th>ID</th><th>Name</th><th>Plan</th><th>MRR</th><th>Billing</th></tr>%s</table>"
                                                         "<p class='muted'>Exports: s3://tw-prod-exports (nightly 02:10 UTC) · DB: prod-db-1 (gateway only)</p>" % rows, user))
            if path == "/admin/users":
                rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (u["id"], u["email"], u["role"], "on" if u["mfa"] else "off", u["last_login"])
                               for u in API["users"])
                return self._send(200, page("Users", "<h2>Console users</h2><table><tr><th>ID</th><th>Email</th><th>Role</th><th>MFA</th><th>Last login</th></tr>%s</table>" % rows, user))
            if path == "/admin/integrations":
                ig = API["integrations"]
                return self._send(200, page("Integrations", "<h2>Integrations</h2><pre>%s</pre>" % html.escape(json.dumps(ig, indent=2)), user))
            return self._nginx(404, "Not Found")
        if path == "/.env":
            return self._send(200, ENV_TEXT, "application/octet-stream", {"Last-Modified": email.utils.formatdate(1795977000, usegmt=True)})
        if path == "/robots.txt":
            return self._file("robots.txt", "text/plain")
        if path in ("/openapi.json", "/api/openapi.json", "/swagger.json", "/api/docs", "/docs/openapi.json", "/api/v1/openapi.json"):
            return self._json(200, OPENAPI)
        if path in ("/backup", "/static", "/packages"):
            return self._send(301, "", "text/html", {"Location": path + "/"})
        if path == "/backup/":
            return self._autoindex("/backup/", "backup")
        if path.startswith(("/backup/", "/static/")):
            rel = path.lstrip("/")
            if ".." not in rel.split("/") and os.path.isfile(os.path.join(SITE, rel)):
                return self._file(rel)
            return self._nginx(404, "Not Found")
        if path == "/api/v1/health":
            return self._json(200, {"status": "ok", "service": "billing-api", "version": "3.18.2", "region": "us-east-1", "db": "ok", "objstore": "degraded"})
        if path == "/api/v1/version":
            return self._json(200, {"version": "3.18.2", "build": "2026-11-20T08:02:11Z", "commit": "4be19c7"})
        if path == "/api/v1/reports/export":
            return self._json(500, {"detail": "Internal Server Error", "error": "CredentialRetrievalError",
                                    "message": "Error when retrieving credentials from custom-process: tw-sso-creds: no machine identity in this pod "
                                               "(expected /var/run/tidewell/mi.jwt); exports must run from bastion-use1 or CI with the "
                                               "ops-infra/aws/config profiles (profile prod-exports)",
                                    "trace": ["billing_api/exports.py:88 in run_export: s3 = boto3.Session(profile_name=settings.AWS_PROFILE).client('s3', endpoint_url=settings.S3_ENDPOINT_URL)",
                                              "botocore/credentials.py:1023 in _retrieve_credentials_using: raise CredentialRetrievalError(provider=self.METHOD, error_msg=stderr.decode('utf-8'))"],
                                    "request_id": hashlib.sha1(os.urandom(8)).hexdigest()[:16]})
        if path.startswith("/api/v1/"):
            return self._json(401, {"detail": "Not authenticated"})
        if path.startswith("/api/v2") or path == "/api":
            if path == "/api":
                return self._json(200, {"v1": "/api/v1", "v2": "/api/v2 (signed)", "openapi": "/openapi.json"})
            code, obj, self._auth = api_v2(self, method, raw, body)
            return self._json(code, obj)
        if path.startswith(("/simple", "/packages/")):
            return self._pypi(path)
        if path.startswith("/ssm/"):
            return self._ssm(method, path, body)
        return self._nginx(404, "Not Found")

    def _handle(self):
        self._st, self._len, self._auth = 0, 0, None
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, MAXBODY)) if n > 0 else b""
        self._body = body
        tls = isinstance(self.connection, ssl.SSLSocket)
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        raw = self.path
        if raw.startswith(("http://", "https://")):
            raw = urllib.parse.urlsplit(raw)._replace(scheme="", netloc="").geturl() or "/"
        u = urllib.parse.urlsplit(raw)
        path = urllib.parse.unquote(u.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        method = self.command
        try:
            if tls or host.startswith(("k8s.", "kubernetes")):
                st, obj, ctype, self._auth = kube(self, method, path, q, body)
                extra = {"Audit-Id": "%s-%s" % (hashlib.sha1(os.urandom(6)).hexdigest()[:8], hashlib.sha1(os.urandom(6)).hexdigest()[:12]),
                         "Cache-Control": "no-cache, private", "X-Kubernetes-Pf-Flowschema-Uid": "c5f1b2a0-6a3e-4f1e-9b1e-3f2d7e4a1c11",
                         "X-Kubernetes-Pf-Prioritylevel-Uid": "8d0b6f2e-2c0a-4d7b-a1f9-5e6c3b2a9d10"}
                if isinstance(obj, (bytes, str)):
                    self._send(st, obj, ctype, extra)
                else:
                    self._send(st, json.dumps(obj), ctype, extra)
            elif s3mini.is_s3(self):
                ak = s3mini._access_key(self)
                role = s3_role(ak)
                self._auth = {"kind": "s3", "ak": (ak or "")[:24], "role": role}
                if role and method == "GET" and path == "/" and not re.match(r"^[a-z0-9][a-z0-9.-]+\.s3\.", host):
                    bk = "".join("<Bucket><Name>%s</Name><CreationDate>2024-09-12T10:0%d:00.000Z</CreationDate></Bucket>" % (b, i) for i, b in enumerate(ALL_BUCKETS))
                    body_x = ('<?xml version="1.0" encoding="UTF-8"?>\n<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner>'
                              '<ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner>'
                              '<Buckets>%s</Buckets></ListAllMyBucketsResult>' % bk)
                    self._send(200, body_x, "application/xml", {"Server": "MinIO", "x-amz-request-id": s3mini._rid()})
                else:
                    st, b, ct, extra, src = s3mini.handle(self, os.path.join(PRIV, "s3"), S3Creds())
                    self._send(st, b, ct, extra)
            elif host.startswith("pypi."):
                self._pypi(path)
            elif host.startswith("ssm."):
                self._ssm(method, path, body)
            else:
                self._console(method, raw, path, q, body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # never leak a traceback
            try:
                self._nginx(500, "Internal Server Error")
            except Exception:
                pass
            self._auth = dict(self._auth or {}, error=repr(e)[:300])
        rec = {"ts": iso(now()), "lure": "cfghook", "src": self.client_address[0], "sport": self.client_address[1], "tls": tls,
               "method": method, "host": self.headers.get("Host", ""), "path": u.path, "query": u.query, "status": self._st, "len": self._len,
               "ua": self.headers.get("User-Agent", ""), "headers": dict(self.headers), "body": body[:8192].decode("utf-8", "replace")}
        if self._auth:
            rec["auth"] = self._auth
        log(rec)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _handle


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def finish_request(self, request, client_address):
        """runs in the per-connection thread: peek the first byte, wrap TLS ClientHello connections"""
        try:
            request.settimeout(20)
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if first == b"\x16":
            try:
                request = TLSCTX.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log({"ts": iso(now()), "lure": "cfghook", "src": client_address[0], "sport": client_address[1], "tls": True,
                     "event": "tls-handshake-failed", "error": repr(e)[:300]})
                return
        try:
            request.settimeout(60)
            self.RequestHandlerClass(request, client_address, self)
        finally:
            if isinstance(request, ssl.SSLSocket):
                try:
                    request.close()
                except OSError:
                    pass


if __name__ == "__main__":
    os.makedirs(os.path.dirname(os.path.abspath(LOG)), exist_ok=True)
    Server(("0.0.0.0", PORT), H).serve_forever()
