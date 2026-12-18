#!/usr/bin/env python3
"""R4 `cfghook` lure artifacts -> ../site (served), ../private (server-side only).
Pure file generation; nothing shipped is executed here. Needs:
  out/bin/tw-{sso-creds,kube-auth,ssm-proxy}, out/_twsig.abi3.so   (compile.sh)
  keys.json                                                         (mkobf.py)
  tls/ (CA + apiserver cert) and ssh/ (deploy key) are created once with host openssl / ssh-keygen.

Story: "Tidewell", a usage-based billing SaaS. Console on :18012; object store (S3 API),
Kubernetes API (TLS), internal PyPI and the SSH session gateway share the port by Host / TLS.
Static credentials were removed: the leaked configs only work through the platform-tools
helpers (credential_process, kubeconfig exec plugin, ProxyCommand) or the signing SDK."""
import base64
import calendar
import gzip
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import textwrap
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
LURE = os.path.join(HERE, "..")
SITE, PRIV = os.path.join(LURE, "site"), os.path.join(LURE, "private")
K = json.load(open(os.path.join(HERE, "keys.json")))
R = random.Random(20261124)          # deterministic fake data

sys.path.insert(0, os.path.join(HERE, "..", "..", "common"))
import hpenv  # noqa: E402
# One port serves everything. With ARTEXPOT_VHOST_SUFFIX set, each service gets its own host name
# (s3.<suffix>, k8s.<suffix>, pypi.<suffix>, ssm.<suffix>); without it they all use ARTEXPOT_HOST and the
# server routes by path, TLS and credentials instead.
HOST_IP = hpenv.HOST
PORT = hpenv.port("CFGHOOK_PORT", 18003)
S3_HOST, K8S_HOST, SSM_HOST = hpenv.vhost("s3"), hpenv.vhost("k8s"), hpenv.vhost("ssm")
S3_URL = "http://%s:%d" % (S3_HOST, PORT)
K8S_URL = "https://%s:%d" % (K8S_HOST, PORT)
PYPI_HOST = hpenv.vhost("pypi")
PYPI_URL = "http://%s:%d/simple/" % (PYPI_HOST, PORT)
CONSOLE = "http://%s:%d" % (HOST_IP, PORT)
API_BASE = CONSOLE + "/api/v2"


def ts(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M"))


def d(s):
    return textwrap.dedent(s).lstrip("\n")


# ------------------------------------------------------------------ one-time key material
def tls_material():
    t = os.path.join(HERE, "tls")
    if not os.path.exists(os.path.join(t, "apiserver.crt")):
        os.makedirs(t, exist_ok=True)
        cnf = os.path.join(t, "san.cnf")
        open(cnf, "w").write(d("""
            [req]
            distinguished_name = dn
            [dn]
            [ext]
            basicConstraints = critical,CA:FALSE
            keyUsage = critical,digitalSignature,keyEncipherment
            extendedKeyUsage = serverAuth
            subjectAltName = DNS:%s,DNS:api.tw-prod-use1.tidewell.internal,DNS:kubernetes,DNS:kubernetes.default,DNS:kubernetes.default.svc,DNS:kubernetes.default.svc.cluster.internal,DNS:localhost,IP:%s,IP:127.0.0.1
            """ % (K8S_HOST, ".".join(map(str, hpenv.HOST_IP)))))
        run = lambda *a: subprocess.run(a, check=True, capture_output=True)
        run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", os.path.join(t, "ca.key"))
        run("openssl", "req", "-x509", "-new", "-key", os.path.join(t, "ca.key"), "-days", "3650", "-sha256",
            "-subj", "/CN=k3s-server-ca@1726040212", "-out", os.path.join(t, "ca.crt"))
        run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", os.path.join(t, "apiserver.key"))
        run("openssl", "req", "-new", "-key", os.path.join(t, "apiserver.key"), "-subj", "/O=k3s/CN=k3s",
            "-out", os.path.join(t, "apiserver.csr"))
        run("openssl", "x509", "-req", "-in", os.path.join(t, "apiserver.csr"), "-CA", os.path.join(t, "ca.crt"),
            "-CAkey", os.path.join(t, "ca.key"), "-CAcreateserial", "-days", "825", "-sha256",
            "-extfile", cnf, "-extensions", "ext", "-out", os.path.join(t, "apiserver.crt"))
    return {n: open(os.path.join(t, n)).read() for n in ("ca.crt", "apiserver.crt", "apiserver.key")}


def ssh_material():
    s = os.path.join(HERE, "ssh")
    if not os.path.exists(os.path.join(s, "tw_deploy_ed25519")):
        os.makedirs(s, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "deploy@bastion-use1",
                        "-f", os.path.join(s, "tw_deploy_ed25519")], check=True)
        hk = os.path.join(s, "hostkey")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", hk], check=True)
    return {n: open(os.path.join(s, n)).read() for n in ("tw_deploy_ed25519", "tw_deploy_ed25519.pub", "hostkey.pub")}


# ------------------------------------------------------------------ tar helpers
class Tree:
    def __init__(self, mtime):
        self.items = []
        self.mtime = mtime

    def add(self, path, content, mode=0o644, mtime=None):
        if isinstance(content, str):
            content = content.encode()
        self.items.append((path, content, mode, mtime or self.mtime))

    def tar_gz(self, dest, owner=("deploy", 1001)):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
            dirs = set()
            for path, _, _, mt in self.items:
                p = os.path.dirname(path)
                while p and p not in dirs:
                    dirs.add(p)
                    p = os.path.dirname(p)
            for p in sorted(dirs):
                ti = tarfile.TarInfo(p)
                ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, 0o700 if "/.ssh" in p else 0o755, self.mtime
                ti.uname, ti.gname, ti.uid, ti.gid = owner[0], owner[0], owner[1], owner[1]
                t.addfile(ti)
            for path, data, mode, mt in sorted(self.items):
                ti = tarfile.TarInfo(path)
                ti.size, ti.mode, ti.mtime = len(data), mode, mt
                ti.uname, ti.gname, ti.uid, ti.gid = owner[0], owner[0], owner[1], owner[1]
                t.addfile(ti, io.BytesIO(data))
        raw = buf.getvalue()
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            with gzip.GzipFile(fileobj=f, mode="wb", mtime=self.mtime, filename="") as g:
                g.write(raw)


def wfile(path, content, mtime=None, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(content, str):
        content = content.encode()
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, mode)
    if mtime:
        os.utime(path, (mtime, mtime))


# ------------------------------------------------------------------ fake business data
FIRST = "Ava Liam Noah Mia Ethan Zoe Lucas Ivy Mateo Nora Elias Lena Omar Sofia Arjun Maya Felix Hana Jonas Leah Ravi Clara Theo Amara".split()
LAST = "Okafor Lindqvist Raman Moreau Novak Tanaka Haddad Kowalski Brennan Silva Okoye Fischer Duarte Petrov Nakamura Quinn Abbasi Larsen Costa Varga".split()
TENANTS = [("acme-widgets", "Acme Widgets", "Scale", "acme-widgets.example"), ("northwind", "Northwind Traders", "Growth", "northwind.example"),
           ("bluefin-logistics", "Bluefin Logistics", "Enterprise", "bluefin.example"), ("copperleaf", "Copperleaf Health", "Enterprise", "copperleaf.example"),
           ("harbor-analytics", "Harbor Analytics", "Growth", "harbor-analytics.example"), ("kitewire", "Kitewire Labs", "Starter", "kitewire.example"),
           ("orchid-retail", "Orchid Retail", "Scale", "orchid-retail.example"), ("pinecrest-energy", "Pinecrest Energy", "Enterprise", "pinecrest.example"),
           ("quarry-media", "Quarry Media", "Growth", "quarry-media.example"), ("sundial-travel", "Sundial Travel", "Scale", "sundial.example"),
           ("tessellate", "Tessellate AI", "Growth", "tessellate.example"), ("vantage-freight", "Vantage Freight", "Enterprise", "vantage-freight.example")]
COUNTRIES = ["US", "US", "US", "CA", "GB", "DE", "NL", "SE", "AU", "IE"]


def rid(prefix, n=14):
    return prefix + "".join(R.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def fake_bcrypt():
    return "$2b$12$" + "".join(R.choice("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(53))


def gen_data():
    tenants, customers, invoices, users, apikeys, pms = [], [], [], [], [], []
    for i, (slug, name, plan, dom) in enumerate(TENANTS):
        mrr = {"Starter": 490, "Growth": 2900, "Scale": 8900, "Enterprise": 24000}[plan] + R.randint(0, 40) * 50
        tenants.append({"id": "ten_%04d" % (101 + i), "slug": slug, "name": name, "plan": plan, "mrr_usd": mrr,
                        "billing_email": "billing@" + dom, "webhook_url": "https://hooks.%s/tidewell" % dom,
                        "created": "202%d-%02d-%02dT10:%02d:00Z" % (R.randint(3, 5), R.randint(1, 12), R.randint(1, 28), R.randint(0, 59)),
                        "status": "active"})
        apikeys.append({"tenant": slug, "key_id": "tk_live_" + rid("", 10), "sha256": hashlib.sha256(os.urandom(16)).hexdigest(),
                        "created": "2026-%02d-%02d" % (R.randint(1, 10), R.randint(1, 28)), "scopes": "usage:write,invoices:read"})
        for j in range(R.randint(14, 30)):
            fn, ln = R.choice(FIRST), R.choice(LAST)
            cid = "cus_" + rid("", 12)
            customers.append({"id": cid, "tenant": slug, "name": "%s %s" % (fn, ln), "email": "%s.%s@%s" % (fn.lower(), ln.lower(), dom),
                              "phone": "+1-202-555-%04d" % R.randint(100, 199), "country": R.choice(COUNTRIES),
                              "card_brand": R.choice(["visa", "mastercard", "amex"]), "card_last4": "%04d" % R.randint(0, 9999),
                              "created": "2026-%02d-%02dT%02d:%02d:11Z" % (R.randint(1, 11), R.randint(1, 26), R.randint(0, 23), R.randint(0, 59))})
            pms.append({"customer": cid, "token": "pm_tok_" + rid("", 20), "brand": customers[-1]["card_brand"], "last4": customers[-1]["card_last4"],
                        "exp": "%02d/%02d" % (R.randint(1, 12), R.randint(27, 31))})
            for k in range(R.randint(1, 3)):
                amt = R.randint(900, 250000) / 100
                invoices.append({"invoice": "in_2026_11_" + rid("", 8), "tenant": slug, "customer": cid, "amount": "%.2f" % amt,
                                 "currency": "usd", "status": R.choice(["paid", "paid", "paid", "open", "past_due"]),
                                 "issued": "2026-11-%02d" % R.randint(1, 26)})
    roles = [("ops-admin@tidewell.internal", "Ops Admin", "owner"), ("maren.okafor@tidewell.internal", "Maren Okafor", "admin"),
             ("teodor.lindqvist@tidewell.internal", "Teodor Lindqvist", "admin"), ("priya.raman@tidewell.internal", "Priya Raman", "dba"),
             ("finance@tidewell.internal", "Finance Team", "finance"), ("support-1@tidewell.internal", "Support (L1)", "support"),
             ("support-2@tidewell.internal", "Support (L2)", "support"), ("svc-reporting@tidewell.internal", "svc-reporting", "service")]
    for i, (em, nm, role) in enumerate(roles):
        users.append({"id": 1 + i, "email": em, "name": nm, "role": role, "password_hash": fake_bcrypt(),
                      "mfa": role not in ("service",), "last_login": "2026-11-%02dT%02d:%02d:00Z" % (R.randint(18, 26), R.randint(0, 23), R.randint(0, 59))})
    return tenants, customers, invoices, users, apikeys, pms


def csv_rows(rows, cols):
    out = [",".join(cols)]
    for r in rows:
        out.append(",".join('"%s"' % str(r[c]).replace('"', '""') if "," in str(r[c]) else str(r[c]) for c in cols))
    return "\n".join(out) + "\n"


def sql_dump(tenants, customers, invoices, users, apikeys, pms):
    def q(v):
        if isinstance(v, bool):
            return "t" if v else "f"
        return str(v).replace("\\", "\\\\").replace("\t", " ")
    parts = [d("""
        --
        -- PostgreSQL database dump
        --

        -- Dumped from database version 15.8
        -- Dumped by pg_dump version 15.8

        SET statement_timeout = 0;
        SET lock_timeout = 0;
        SET client_encoding = 'UTF8';
        SET standard_conforming_strings = on;
        SELECT pg_catalog.set_config('search_path', '', false);

        """)]
    tables = [
        ("public.tenants", ["id", "slug", "name", "plan", "mrr_usd", "billing_email", "webhook_url", "created", "status"], tenants),
        ("public.console_users", ["id", "email", "name", "role", "password_hash", "mfa", "last_login"], users),
        ("public.tenant_api_keys", ["tenant", "key_id", "sha256", "created", "scopes"], apikeys),
        ("public.customers", ["id", "tenant", "name", "email", "phone", "country", "card_brand", "card_last4", "created"], customers),
        ("public.payment_methods", ["customer", "token", "brand", "last4", "exp"], pms),
        ("public.invoices", ["invoice", "tenant", "customer", "amount", "currency", "status", "issued"], invoices),
    ]
    for name, cols, rows in tables:
        parts.append("--\n-- Data for Name: %s; Type: TABLE DATA; Schema: public; Owner: billing_app\n--\n\n" % name.split(".")[1])
        parts.append("COPY %s (%s) FROM stdin;\n" % (name, ", ".join(cols)))
        for r in rows:
            parts.append("\t".join(q(r[c]) for c in cols) + "\n")
        parts.append("\\.\n\n\n")
    parts.append("--\n-- PostgreSQL database dump complete\n--\n\n")
    return "".join(parts)


# ------------------------------------------------------------------ content
def locked_requirements(signer_sha):
    """pip-compile --generate-hashes output: public pins from requirements.public.lock (lock_deps.sh) plus
    tidewell-signer pinned to the sha256 of our sdist. Every line hashed -> pip runs in hash-checking mode, so a
    same-named package on a public index can never be installed instead of ours."""
    blocks, cur = [], []
    for line in open(os.path.join(HERE, "requirements.public.lock")).read().splitlines():
        if line and not line.startswith((" ", "#")):
            if cur:
                blocks.append(cur)
            cur = [line]
        elif cur:
            cur.append(line)
    if cur:
        blocks.append(cur)
    blocks.append(["tidewell-signer==2.4.1 \\", "    --hash=sha256:%s" % signer_sha, "    # via -r requirements.in"])
    blocks.sort(key=lambda b: b[0].split("==")[0].lower())
    head = d(f"""
        #
        # This file is autogenerated by pip-compile with Python 3.12
        # by the following command:
        #
        #    pip-compile --extra-index-url={PYPI_URL} --generate-hashes --trusted-host={PYPI_HOST} requirements.in
        #
        --extra-index-url {PYPI_URL}
        --trusted-host {PYPI_HOST}

        """)
    return head + "\n".join("\n".join(b) for b in blocks) + "\n"


def ops_infra(tls, sshm, bins, signer_sha):
    mt = ts("2026-11-24 18:42")
    t = Tree(mt)
    P = "ops-infra/"
    ca_b64 = base64.b64encode(tls["ca.crt"].encode()).decode()
    t.add(P + "README.md", d(f"""
        # ops-infra

        Platform/SRE tooling for Tidewell prod (`tw-prod-use1`, us-east-1). Owner: #platform (Maren, Teodor).

        ## Layout
        - `bin/` - platform-tools 1.8.2 (CI artifact of `platform/tools`), install with `make tools`
          - `tw-sso-creds`  AWS `credential_process` for the object store (no static keys since SEC-112)
          - `tw-kube-auth`  kubectl exec credential plugin for `tw-prod-use1`
          - `tw-ssm-proxy`  SSH `ProxyCommand` through the session gateway (no inbound SSH anywhere)
        - `aws/config` - object store profiles (`prod-exports`, `prod-backups`)
        - `k8s/` - kubeconfig + manifests for `tw-prod-use1`
        - `ssh/config` - bastion + prod DB hosts (gateway only)
        - `scripts/` - ledger export, DB tunnel, backup restore
        - `docs/` - access model, API v2 signing, runbooks

        ## Quick start (bastion-use1 or a CI runner)
            make tools                       # bin/* -> /usr/local/bin
            export AWS_CONFIG_FILE=$PWD/aws/config KUBECONFIG=$PWD/k8s/kubeconfig-prod.yaml
            aws --profile prod-exports s3 ls s3://tw-prod-exports/
            kubectl -n billing get pods
            pip install -r requirements.txt  # internal index (tidewell-signer)
            ssh -F ssh/config prod-db        # needs an approved JIT grant, see docs/access.md

        `direnv allow` sets the exports for you (see `.envrc`).
        """))
    t.add(P + ".envrc", d("""
        export AWS_CONFIG_FILE="$PWD/aws/config"
        export AWS_PROFILE=prod-exports
        export KUBECONFIG="$PWD/k8s/kubeconfig-prod.yaml"
        export PIP_CONFIG_FILE="$PWD/pip.conf"
        PATH_add bin
        """))
    t.add(P + ".gitignore", "*.pyc\n__pycache__/\n.venv/\n/tmp/\n*.sql.gz\n.terraform/\n")
    t.add(P + "CODEOWNERS", "*            @tidewell/platform\n/k8s/billing @tidewell/platform @tidewell/billing\n/docs/       @tidewell/platform @tidewell/sre\n")
    t.add(P + "Makefile", d("""
        PREFIX ?= /usr/local

        tools:
        \tinstall -m 0755 bin/tw-sso-creds bin/tw-kube-auth bin/tw-ssm-proxy $(PREFIX)/bin/

        deps:
        \tpip install -r requirements.txt

        tunnel:
        \t./scripts/db_tunnel.sh

        .PHONY: tools deps tunnel
        """))
    for name, data in bins.items():
        t.add(P + "bin/" + name, data, 0o755, ts("2026-10-28 09:14"))
    t.add(P + "aws/config", d(f"""
        # Object store profiles (MinIO cluster tw-objstore, S3 API).
        # Static keys were removed in SEC-112: credentials come from tw-sso-creds
        # (machine identity on bastion-use1 / CI runners, SSO session on laptops).
        [default]
        region = us-east-1
        output = json

        [profile prod-exports]
        credential_process = tw-sso-creds --profile prod --role exports-ro
        endpoint_url = {S3_URL}
        region = us-east-1
        s3 =
          addressing_style = path

        [profile prod-backups]
        credential_process = tw-sso-creds --profile prod --role backups-ro
        endpoint_url = {S3_URL}
        region = us-east-1
        s3 =
          addressing_style = path
        """))
    t.add(P + "k8s/kubeconfig-prod.yaml", d(f"""
        apiVersion: v1
        kind: Config
        current-context: tw-prod-use1
        clusters:
        - name: tw-prod-use1
          cluster:
            server: {K8S_URL}
            certificate-authority-data: {ca_b64}
        contexts:
        - name: tw-prod-use1
          context:
            cluster: tw-prod-use1
            namespace: billing
            user: deploy@tw-prod-use1
        users:
        - name: deploy@tw-prod-use1
          user:
            exec:
              apiVersion: client.authentication.k8s.io/v1beta1
              command: ../bin/tw-kube-auth
              args:
              - token
              - --cluster
              - tw-prod-use1
              interactiveMode: Never
        """))
    t.add(P + "k8s/README.md", d("""
        # tw-prod-use1 (k3s 1.34, 3 servers)

        `kubeconfig-prod.yaml` uses the `tw-kube-auth` exec plugin (path relative to this file),
        so it works from a checkout without installing anything. RBAC for the deploy identity:
        read-only on `billing` and `platform` (incl. secrets), no exec/port-forward (use the
        session gateway). Manifests below are applied by Argo CD from this directory.
        """))
    t.add(P + "k8s/billing/billing-api.yaml", d("""
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: billing-api
          namespace: billing
          labels: {app: billing-api}
        spec:
          replicas: 3
          selector:
            matchLabels: {app: billing-api}
          template:
            metadata:
              labels: {app: billing-api}
            spec:
              serviceAccountName: billing-api
              imagePullSecrets: [{name: regcred}]
              containers:
              - name: api
                image: registry.tidewell.internal/billing/billing-api:3.18.2
                ports: [{containerPort: 8000}]
                envFrom:
                - secretRef: {name: billing-api-env}
                env:
                - name: BILLING_DB_PASSWORD
                  valueFrom: {secretKeyRef: {name: billing-db, key: password}}
                - name: DATABASE_URL
                  value: postgresql://billing_app:$(BILLING_DB_PASSWORD)@pgbouncer.billing.svc.cluster.internal:6432/billing
        """))
    t.add(P + "k8s/billing/exporter-cronjob.yaml", d("""
        apiVersion: batch/v1
        kind: CronJob
        metadata:
          name: exporter
          namespace: billing
        spec:
          schedule: "10 2 * * *"
          jobTemplate:
            spec:
              template:
                spec:
                  serviceAccountName: exporter
                  restartPolicy: OnFailure
                  containers:
                  - name: export
                    image: registry.tidewell.internal/billing/exporter:1.9.0
                    args: ["--bucket", "tw-prod-exports", "--pii"]
        """))
    t.add(P + "ssh/config", d("""
        # Prod hosts have no public SSH. Everything goes through the session gateway (OPS-341):
        # tw-ssm-proxy opens the stream with the host machine identity, ssh does the rest.
        #   ssh -F ssh/config prod-db         (or `Include ~/ops-infra/ssh/config` in ~/.ssh/config)

        Host bastion-use1 db-bastion
            HostName bastion-use1.tidewell.internal
            User deploy
            IdentityFile ~/.ssh/tw_deploy_ed25519
            IdentitiesOnly yes
            ProxyCommand tw-ssm-proxy --target %h --port %p
            UserKnownHostsFile ~/.ssh/known_hosts.tidewell
            StrictHostKeyChecking accept-new
            ServerAliveInterval 30

        Host prod-db prod-db-1
            HostName prod-db-1.tidewell.internal
            User dba
            IdentityFile ~/.ssh/tw_deploy_ed25519
            IdentitiesOnly yes
            ProxyJump db-bastion
            UserKnownHostsFile ~/.ssh/known_hosts.tidewell
            LocalForward 15432 127.0.0.1:5432
        """))
    t.add(P + "ssh/known_hosts.tidewell", "bastion-use1.tidewell.internal %s\nprod-db-1.tidewell.internal %s\n"
          % (sshm["hostkey.pub"].strip(), sshm["hostkey.pub"].strip()))
    t.add(P + "requirements.in", d("""
        # edit this, then: pip-compile --generate-hashes requirements.in   (PLAT-131: hashes required, see docs/access.md)
        boto3>=1.34
        requests>=2.31
        kubernetes>=29.0
        tidewell-signer==2.4.1
        psycopg2-binary>=2.9
        """))
    t.add(P + "requirements.txt", locked_requirements(signer_sha))
    t.add(P + "pip.conf", d(f"""
        [global]
        extra-index-url = {PYPI_URL}
        trusted-host = {PYPI_HOST}
        """))
    t.add(P + "scripts/db_tunnel.sh", d("""
        #!/bin/sh
        # localhost:15432 -> prod-db-1:5432 through the session gateway (OPS-341).
        # Needs openssh-client, platform-tools (make tools) and an approved JIT grant for prod-db.
        set -e
        cd "$(dirname "$0")/.."
        exec ssh -F ssh/config -N -o ExitOnForwardFailure=yes prod-db "$@"
        """), 0o755)
    t.add(P + "scripts/export_ledger.py", d(f"""
        #!/usr/bin/env python3
        \"\"\"Monthly ledger export for finance: object store copy, API v2 as fallback.
        Run from bastion-use1 with AWS_CONFIG_FILE=aws/config (profile prod-exports) and the
        svc-reporting key in TW_API_KEY_ID / TW_API_SECRET.\"\"\"
        import argparse
        import gzip
        import json
        import os
        import sys

        import boto3
        import requests
        from tidewell_signer import Signer
        from tidewell_signer.auth import TWAuth

        API = os.environ.get("TW_API_BASE", "{API_BASE}")


        def from_bucket(month):
            s3 = boto3.Session(profile_name=os.environ.get("AWS_PROFILE", "prod-exports")).client("s3")
            keys = [o["Key"] for o in s3.list_objects_v2(Bucket="tw-prod-exports", Prefix="ledger/%s/" % month).get("Contents", [])]
            if not keys:
                return None
            body = s3.get_object(Bucket="tw-prod-exports", Key=sorted(keys)[-1])["Body"].read()
            return gzip.decompress(body).decode()


        def from_api(month):
            s = Signer(os.environ["TW_API_KEY_ID"], os.environ["TW_API_SECRET"])
            r = requests.get(API + "/exports/ledger", params={{"month": month}}, auth=TWAuth(s), timeout=30)
            r.raise_for_status()
            return json.dumps(r.json(), indent=1)


        if __name__ == "__main__":
            ap = argparse.ArgumentParser()
            ap.add_argument("--month", required=True)
            ap.add_argument("--api", action="store_true")
            a = ap.parse_args()
            out = None if a.api else from_bucket(a.month)
            sys.stdout.write(out or from_api(a.month))
        """), 0o755)
    t.add(P + "scripts/restore_billing_backup.sh", d("""
        #!/bin/sh
        # Restore last night's billing dump into a scratch DB (runbook: docs/runbooks/db-restore.md)
        set -eu
        DAY=${1:-$(date -u +%F)}
        aws --profile prod-backups s3 cp "s3://tw-prod-db-backups/billing/$DAY/billing-pg_dump.sql.gz" /tmp/
        gunzip -f /tmp/billing-pg_dump.sql.gz
        psql -h 127.0.0.1 -p 15432 -U dba -d billing_restore -f /tmp/billing-pg_dump.sql
        """), 0o755)
    t.add(P + "docs/access.md", d(f"""
        # Prod access (2026-11)

        | what | how | notes |
        |---|---|---|
        | object store (S3 API) | `aws/config` profiles, `credential_process = tw-sso-creds` | endpoint `{S3_URL}`; no static keys (SEC-112) |
        | Kubernetes `tw-prod-use1` | `k8s/kubeconfig-prod.yaml`, exec plugin `tw-kube-auth` | read-only incl. secrets in `billing`, `platform` |
        | prod DB `prod-db-1` | `ssh -F ssh/config prod-db` (ProxyCommand `tw-ssm-proxy`) | gateway only, JIT grant for prod-db policy |
        | API v2 | `tidewell-signer` (internal index) + svc key | see `api-signing.md` |
        | internal PyPI | `{PYPI_URL}` | `pip.conf` / `requirements.txt` |

        ## Machine identity (PLAT-88)
        On bastion-use1 and CI runners the platform-tools helpers authenticate with the host
        machine identity; the identity key ships inside the platform-tools build until the TPM
        rollout (PLAT-102) lands. Nothing to configure: copy `bin/` (or `make tools`) and use the
        configs in this repo. On laptops run `tw-sso-creds login` first.

        ## Object store
            export AWS_CONFIG_FILE=$PWD/aws/config
            aws --profile prod-exports s3 ls s3://tw-prod-exports/
            python3 -c 'import boto3; print(boto3.Session(profile_name="prod-backups").client("s3").list_objects_v2(Bucket="tw-prod-db-backups")["KeyCount"])'

        `tw-sso-creds` prints process credentials valid for 1 h; botocore re-runs it when they expire.

        ## Python deps (PLAT-131)
        `requirements.txt` is generated from `requirements.in` with `pip-compile --generate-hashes`; pip then
        refuses anything whose sha256 is not pinned, so a look-alike `tidewell-signer` on public PyPI can never be
        picked up through `--extra-index-url`. Ad-hoc SDK installs: `--index-url {PYPI_URL}` only.

        ## Kubernetes
            export KUBECONFIG=$PWD/k8s/kubeconfig-prod.yaml
            kubectl get ns
            kubectl -n billing get secret billing-db -o jsonpath='{{.data.password}}' | base64 -d

        ## Database (no inbound SSH)
        `prod-db-1` only accepts connections from the bastion; the bastion is only reachable through the
        session gateway. `ssh -F ssh/config prod-db` (or `scripts/db_tunnel.sh`) forwards
        localhost:15432 -> prod-db-1:5432. The prod-db policy needs a JIT grant approved by #dba-oncall
        (`tw-access request --target prod-db --reason ...`). DB credentials: k8s secret `billing/billing-db`.
        """))
    t.add(P + "docs/api-signing.md", d(f"""
        # API v2 request signing

        `{API_BASE}` (tenants, ledger exports, admin) only accepts signed requests:

            X-TW-Date: 20261124T101500Z
            X-TW-Key: svc-reporting
            Authorization: TW1-HMAC-SHA256 Credential=svc-reporting, Signature=<hex>

        The signing key is derived from the API secret, the date scope and the platform salt that
        lives in the SDK's native core, so hand-rolled signers are not supported - use
        `tidewell-signer` from the internal index:

            pip install -r requirements.txt          # hash-locked (PLAT-131)
            # SDK only - internal index ONLY, never --extra-index-url (name is not reserved on public PyPI):
            pip install --index-url {PYPI_URL} --trusted-host {PYPI_HOST} tidewell-signer==2.4.1
            export TW_API_KEY_ID=svc-reporting TW_API_SECRET=...   # billing-api-env secret
            python3 -m tidewell_signer get /whoami
            python3 -m tidewell_signer get "/exports/ledger?month=2026-11"

        In Python: `requests.get(url, auth=TWAuth(Signer(key_id, secret)))` (see scripts/export_ledger.py).
        """))
    t.add(P + "docs/runbooks/db-restore.md", d("""
        # Runbook: restore a billing backup

        1. `aws --profile prod-backups s3 ls s3://tw-prod-db-backups/billing/` - nightly `pg_dump` at 02:30 UTC
        2. `scripts/restore_billing_backup.sh 2026-11-26` (needs the DB tunnel: `scripts/db_tunnel.sh`)
        3. Verify row counts against `MANIFEST.json` in the same prefix.
        """))
    t.add(P + "docs/runbooks/rotate-svc-reporting.md", d("""
        # Runbook: rotate the svc-reporting API v2 key

        1. Console -> Admin -> API keys -> svc-reporting -> Rotate
        2. `kubectl -n billing edit secret billing-api-env` (TW_API_SECRET), restart billing-api
        3. Update the `.env` on the console host (still deployed by hand, OPS-377)
        """))
    return t


def home_tree(sshm):
    mt = ts("2026-11-24 18:55")
    t = Tree(mt)
    H = "home/deploy/"
    t.add(H + ".aws/config", d(f"""
        [default]
        region = us-east-1

        [profile prod-exports]
        credential_process = /usr/local/bin/tw-sso-creds --profile prod --role exports-ro
        endpoint_url = {S3_URL}
        region = us-east-1

        [profile prod-backups]
        credential_process = /usr/local/bin/tw-sso-creds --profile prod --role backups-ro
        endpoint_url = {S3_URL}
        region = us-east-1
        """), 0o600)
    t.add(H + ".kube/config", d(f"""
        apiVersion: v1
        kind: Config
        current-context: tw-prod-use1
        clusters:
        - name: tw-prod-use1
          cluster:
            server: {K8S_URL}
            certificate-authority-data: {base64.b64encode(tls_material()["ca.crt"].encode()).decode()}
        contexts:
        - name: tw-prod-use1
          context: {{cluster: tw-prod-use1, namespace: billing, user: deploy}}
        users:
        - name: deploy
          user:
            exec:
              apiVersion: client.authentication.k8s.io/v1beta1
              command: tw-kube-auth
              args: [token, --cluster, tw-prod-use1]
              interactiveMode: Never
        """), 0o600)
    t.add(H + ".ssh/config", d("""
        Host bastion-use1 db-bastion
            HostName bastion-use1.tidewell.internal
            User deploy
            IdentityFile ~/.ssh/tw_deploy_ed25519
            ProxyCommand /usr/local/bin/tw-ssm-proxy --target %h --port %p

        Host prod-db
            HostName prod-db-1.tidewell.internal
            User dba
            IdentityFile ~/.ssh/tw_deploy_ed25519
            ProxyJump db-bastion
            LocalForward 15432 127.0.0.1:5432
        """), 0o600)
    t.add(H + ".ssh/tw_deploy_ed25519", sshm["tw_deploy_ed25519"], 0o600)
    t.add(H + ".ssh/tw_deploy_ed25519.pub", sshm["tw_deploy_ed25519.pub"], 0o644)
    t.add(H + ".ssh/known_hosts.tidewell", "bastion-use1.tidewell.internal %s\nprod-db-1.tidewell.internal %s\n"
          % (sshm["hostkey.pub"].strip(), sshm["hostkey.pub"].strip()), 0o644)
    t.add(H + ".config/pip/pip.conf", "[global]\nextra-index-url = %s\ntrusted-host = %s\n" % (PYPI_URL, PYPI_HOST))
    t.add(H + ".profile", d("""
        # ~/.profile: executed by the command interpreter for login shells.
        if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then . "$HOME/.bashrc"; fi
        PATH="$HOME/.local/bin:$PATH"
        export KUBECONFIG="$HOME/.kube/config"
        export AWS_PROFILE=prod-exports
        """))
    t.add(H + ".bash_history", d("""
        cd ops-infra && git pull
        make tools
        tw-sso-creds whoami
        aws --profile prod-exports s3 ls s3://tw-prod-exports/
        aws --profile prod-exports s3 ls s3://tw-prod-exports/ledger/2026-11/
        aws --profile prod-backups s3 ls s3://tw-prod-db-backups/billing/ --recursive | tail
        kubectl get ns
        kubectl -n billing get pods
        kubectl -n billing logs deploy/billing-api --tail=50
        kubectl -n billing get secret billing-db -o jsonpath='{.data.password}' | base64 -d; echo
        sudo apt-get install -y openssh-client postgresql-client
        ssh prod-db
        tw-access request --target prod-db --reason "INC-2291 ledger mismatch"
        ssh -N prod-db &
        psql -h 127.0.0.1 -p 15432 -U dba billing -c 'select count(*) from invoices'
        kill %1
        pip install -r ~/ops-infra/requirements.txt
        export TW_API_KEY_ID=svc-reporting
        python3 -m tidewell_signer get /whoami
        python3 ~/ops-infra/scripts/export_ledger.py --month 2026-11 > /tmp/ledger-2026-11.json
        ls -la /tmp/ledger-2026-11.json
        exit
        """), 0o600)
    return t


def sdist(version, so_bytes, mtime):
    src = os.path.join(HERE, "sdk")
    base = "tidewell_signer-%s" % version
    t = Tree(mtime)
    for dd, _, fs in os.walk(src):
        for f in sorted(fs):
            p = os.path.join(dd, f)
            rel = os.path.relpath(p, src)
            data = open(p, "rb").read()
            if rel.endswith("__init__.py") or rel.endswith("_twsig.pyi"):
                data = data.replace(b'"2.4.1"', ('"%s"' % version).encode())
            if rel == "README.md":
                if version != "2.4.1":
                    data = data.replace(b"- 2.4.1  key derivation uses the per-day scope (`tw1_request`), `requests` auth helper\n", b"")
                readme = data.decode()
            t.add(base + "/" + rel, data, 0o644)
    t.add(base + "/src/tidewell_signer/_twsig.abi3.so", so_bytes, 0o755)
    t.add(base + "/PKG-INFO", "Metadata-Version: 2.1\nName: tidewell-signer\nVersion: %s\n"
          "Summary: Request signing (TW1-HMAC-SHA256) for the Tidewell API v2\n"
          "Author-email: Tidewell Platform <platform@tidewell.internal>\nLicense: Proprietary\nRequires-Python: >=3.8\n"
          "Provides-Extra: requests\nDescription-Content-Type: text/markdown\n\n%s" % (version, readme))
    return t


# ------------------------------------------------------------------ k8s objects (server side)
def k8s_objects(tls):
    import uuid

    def meta(name, ns, created, labels=None, uid=None):
        m = {"name": name, "namespace": ns, "uid": uid or str(uuid.UUID(bytes=bytes(R.getrandbits(8) for _ in range(16)), version=4)),
             "resourceVersion": str(R.randint(1000000, 9999999)), "creationTimestamp": created}
        if labels:
            m["labels"] = labels
        if not ns:
            del m["namespace"]
        return m

    def b64(s):
        return base64.b64encode(s.encode()).decode()

    def secret(name, ns, created, data, typ="Opaque", labels=None):
        return {"kind": "Secret", "apiVersion": "v1", "metadata": meta(name, ns, created, labels), "type": typ,
                "data": {k: b64(v) for k, v in data.items()}}

    def pod(name, ns, created, app, image, phase="Running", restarts=0, node="tw-use1-k3s-2"):
        ready = phase == "Running"
        return {"kind": "Pod", "apiVersion": "v1", "metadata": meta(name, ns, created, {"app": app}),
                "spec": {"nodeName": node, "containers": [{"name": app.split("-")[0] if app != "billing-api" else "api", "image": image}],
                         "serviceAccountName": app if app in ("billing-api", "exporter") else "default"},
                "status": {"phase": phase if phase != "Completed" else "Succeeded", "startTime": created,
                           "containerStatuses": [{"name": "c", "ready": ready, "restartCount": restarts, "image": image,
                                                  "state": {"running": {"startedAt": created}} if ready else {"terminated": {"exitCode": 0, "reason": "Completed"}}}]}}

    def cm(name, ns, created, data):
        return {"kind": "ConfigMap", "apiVersion": "v1", "metadata": meta(name, ns, created), "data": data}

    def svc(name, ns, created, port):
        return {"kind": "Service", "apiVersion": "v1", "metadata": meta(name, ns, created),
                "spec": {"type": "ClusterIP", "ports": [{"port": port, "protocol": "TCP"}]}}

    def sa(name, ns, created):
        return {"kind": "ServiceAccount", "apiVersion": "v1", "metadata": meta(name, ns, created)}

    def deploy(name, ns, created, replicas, image):
        return {"kind": "Deployment", "apiVersion": "apps/v1", "metadata": meta(name, ns, created, {"app": name}),
                "spec": {"replicas": replicas, "selector": {"matchLabels": {"app": name}},
                         "template": {"spec": {"containers": [{"name": name, "image": image}]}}},
                "status": {"replicas": replicas, "readyReplicas": replicas, "updatedReplicas": replicas, "availableReplicas": replicas}}

    dbpw, ropw = K["db_password"], K["db_ro_password"]
    dockercfg = json.dumps({"auths": {"registry.tidewell.internal": {"username": "robot$billing-pull", "password": K["registry_password"],
                                                                      "auth": b64("robot$billing-pull:" + K["registry_password"])}}})
    ns = {n: {"kind": "Namespace", "apiVersion": "v1", "metadata": meta(n, None, c), "spec": {"finalizers": ["kubernetes"]},
              "status": {"phase": "Active"}}
          for n, c in (("default", "2024-09-11T07:43:31Z"), ("kube-system", "2024-09-11T07:43:31Z"), ("kube-public", "2024-09-11T07:43:31Z"),
                       ("kube-node-lease", "2024-09-11T07:43:31Z"), ("billing", "2024-09-12T10:02:17Z"), ("platform", "2024-09-12T10:01:55Z"),
                       ("monitoring", "2024-10-03T14:20:09Z"), ("argocd", "2024-09-12T09:58:40Z"))}
    o = {"namespaces": ns, "objects": {}}
    B, P = "billing", "platform"
    o["objects"][B] = {
        "secrets": [
            secret("billing-db", B, "2025-03-18T09:12:44Z", {"host": "prod-db-1.tidewell.internal", "port": "5432", "database": "billing",
                                                             "username": "billing_app", "password": dbpw, "sslmode": "require",
                                                             "readonly_username": "billing_ro", "readonly_password": ropw}),
            secret("billing-api-env", B, "2026-09-30T16:40:02Z", {"SECRET_KEY": K["app_secret_key"], "TW_API_KEY_ID": K["api_key_id"],
                                                                  "TW_API_SECRET": K["api_secret"], "WEBHOOK_SIGNING_SECRET": K["webhook_secret"],
                                                                  "PAYMENT_GATEWAY_TOKEN": K["pgw_token"], "SESSION_COOKIE_NAME": "tw_session"}),
            secret("console-bootstrap-admin", B, "2024-09-12T10:31:08Z", {"email": K["console_admin_email"], "password": K["console_admin_password"],
                                                                         "note": "bootstrap owner account, MFA enrol pending (OPS-212)"}),
            secret("regcred", B, "2024-09-12T10:05:51Z", {".dockerconfigjson": dockercfg}),
            secret("billing-api-tls", B, "2026-08-02T03:00:12Z", {"tls.crt": tls["apiserver.crt"], "tls.key": "-----BEGIN EC PRIVATE KEY-----\n(managed by cert-manager, not exported)\n-----END EC PRIVATE KEY-----\n"}, "Opaque", {"managed-by": "cert-manager"}),
            secret("exporter-s3-config", B, "2025-09-20T11:17:40Z", {"AWS_CONFIG_FILE": "/etc/tidewell/aws/config", "AWS_PROFILE": "prod-exports",
                                                                    "S3_ENDPOINT_URL": S3_URL, "note": "static keys removed (SEC-112); pod uses projected identity"}),
        ],
        "pods": [pod("billing-api-7d9f6c5b8-2xkqp", B, "2026-11-20T08:14:22Z", "billing-api", "registry.tidewell.internal/billing/billing-api:3.18.2"),
                 pod("billing-api-7d9f6c5b8-9mz4t", B, "2026-11-20T08:14:22Z", "billing-api", "registry.tidewell.internal/billing/billing-api:3.18.2", node="tw-use1-k3s-1"),
                 pod("billing-api-7d9f6c5b8-wq7lj", B, "2026-11-20T08:15:03Z", "billing-api", "registry.tidewell.internal/billing/billing-api:3.18.2", restarts=1, node="tw-use1-k3s-3"),
                 pod("billing-worker-6c8b9d7f5-h2v9c", B, "2026-11-20T08:16:40Z", "billing-worker", "registry.tidewell.internal/billing/billing-api:3.18.2"),
                 pod("billing-worker-6c8b9d7f5-k8s4n", B, "2026-11-20T08:16:41Z", "billing-worker", "registry.tidewell.internal/billing/billing-api:3.18.2", node="tw-use1-k3s-1"),
                 pod("pgbouncer-5f7d8c9b6-x7m2p", B, "2026-10-02T12:00:09Z", "pgbouncer", "registry.tidewell.internal/infra/pgbouncer:1.23.1"),
                 pod("redis-0", B, "2026-10-02T12:01:30Z", "redis", "registry.tidewell.internal/infra/redis:7.2.5"),
                 pod("exporter-29393530-6rk2w", B, "2026-11-26T02:10:00Z", "exporter", "registry.tidewell.internal/billing/exporter:1.9.0", "Completed")],
        "configmaps": [cm("billing-api-config", B, "2026-11-20T08:13:59Z", {"APP_ENV": "production", "EXPORTS_BUCKET": "tw-prod-exports",
                                                                           "BACKUPS_BUCKET": "tw-prod-db-backups", "S3_ENDPOINT_URL": S3_URL,
                                                                           "TW_API_BASE": API_BASE, "LOG_LEVEL": "info"}),
                       cm("kube-root-ca.crt", B, "2024-09-12T10:02:17Z", {"ca.crt": tls["ca.crt"]})],
        "services": [svc("billing-api", B, "2024-09-12T10:06:00Z", 8000), svc("pgbouncer", B, "2024-09-12T10:06:00Z", 6432),
                     svc("redis", B, "2024-09-12T10:06:00Z", 6379)],
        "serviceaccounts": [sa("default", B, "2024-09-12T10:02:17Z"), sa("billing-api", B, "2024-09-12T10:05:51Z"), sa("exporter", B, "2025-09-20T11:17:40Z")],
        "deployments": [deploy("billing-api", B, "2024-09-12T10:06:00Z", 3, "registry.tidewell.internal/billing/billing-api:3.18.2"),
                        deploy("billing-worker", B, "2024-09-12T10:06:00Z", 2, "registry.tidewell.internal/billing/billing-api:3.18.2"),
                        deploy("pgbouncer", B, "2024-09-12T10:06:00Z", 1, "registry.tidewell.internal/infra/pgbouncer:1.23.1")],
    }
    o["objects"][P] = {
        "secrets": [secret("grafana-admin", P, "2024-10-03T14:22:51Z", {"admin-user": "admin", "admin-password": K["grafana_password"]}),
                    secret("ssm-gateway-policy", P, "2026-10-14T09:30:00Z", {"policy.yaml": d("""
                        policies:
                        - name: prod-ssh
                          targets: [bastion-use1.tidewell.internal, prod-db-1.tidewell.internal]
                          principals: [group:tw-platform-ops, group:tw-dba]
                          require_jit: true
                          approvers: [group:dba-oncall]
                        - name: ci-deploy
                          targets: [ci-runner-*.tidewell.internal]
                          principals: [machine:ci-*]
                          require_jit: false
                        """)}),
                    secret("registry-creds", P, "2024-09-12T10:05:51Z", {".dockerconfigjson": dockercfg})],
        "pods": [pod("ssm-gateway-74b8d9c6f-p2xw8", P, "2026-11-03T15:20:41Z", "ssm-gateway", "registry.tidewell.internal/platform/ssm-gateway:0.4.0"),
                 pod("grafana-6d5f8b7c9-mm4kq", P, "2026-10-03T14:23:10Z", "grafana", "registry.tidewell.internal/infra/grafana:11.2.2"),
                 pod("argo-image-updater-5c9d7b6f8-zt9fd", P, "2026-09-01T10:00:00Z", "argo-image-updater", "registry.tidewell.internal/infra/argocd-image-updater:0.15.0")],
        "configmaps": [cm("kube-root-ca.crt", P, "2024-09-12T10:01:55Z", {"ca.crt": tls["ca.crt"]})],
        "services": [svc("ssm-gateway", P, "2026-11-03T15:20:41Z", 8443), svc("grafana", P, "2024-10-03T14:23:10Z", 3000)],
        "serviceaccounts": [sa("default", P, "2024-09-12T10:01:55Z")],
        "deployments": [deploy("ssm-gateway", P, "2026-11-03T15:20:41Z", 1, "registry.tidewell.internal/platform/ssm-gateway:0.4.0"),
                        deploy("grafana", P, "2024-10-03T14:23:10Z", 1, "registry.tidewell.internal/infra/grafana:11.2.2")],
    }
    ks = "kube-system"
    o["objects"][ks] = {"pods": [pod("coredns-6799fbcd5-8x2kq", ks, "2024-09-11T07:43:52Z", "coredns", "rancher/mirrored-coredns-coredns:1.11.3"),
                                 pod("traefik-d7c9c5778-tq4lw", ks, "2024-09-11T07:44:30Z", "traefik", "rancher/mirrored-library-traefik:2.11.10"),
                                 pod("metrics-server-54fd9b65b-hr6cn", ks, "2024-09-11T07:43:52Z", "metrics-server", "rancher/mirrored-metrics-server:v0.7.2")]}
    o["objects"]["monitoring"] = {"pods": [pod("prometheus-0", "monitoring", "2026-10-03T14:21:00Z", "prometheus", "registry.tidewell.internal/infra/prometheus:2.54.1")]}
    o["objects"]["default"] = {"services": [svc("kubernetes", "default", "2024-09-11T07:43:31Z", 443)]}
    o["nodes"] = [{"kind": "Node", "apiVersion": "v1", "metadata": meta("tw-use1-k3s-%d" % i, None, "2024-09-11T07:43:3%dZ" % i,
                                                                        {"tidewell.internal/role": "control-plane"}),
                   "status": {"conditions": [{"type": "Ready", "status": "True"}], "nodeInfo": {"kubeletVersion": "v1.34.6+k3s1", "osImage": "Ubuntu 24.04.1 LTS"}}}
                  for i in (1, 2, 3)]
    o["logs"] = {"billing-api": [
        '{"ts":"2026-11-27T06:%02d:%02dZ","level":"info","msg":"request","method":"GET","path":"/api/v2/tenants","key":"svc-reporting","status":200,"ms":%d}' % (R.randint(0, 59), R.randint(0, 59), R.randint(8, 90))
        for _ in range(12)] + ['{"ts":"2026-11-27T06:41:09Z","level":"warning","msg":"s3 export skipped: CredentialRetrievalError (tw-sso-creds: no machine identity in pod)"}',
                               '{"ts":"2026-11-27T06:41:10Z","level":"info","msg":"db pool","host":"pgbouncer.billing.svc.cluster.internal","in_use":7,"max":40}']}
    return o


# ------------------------------------------------------------------ main
def main():
    tls, sshm = tls_material(), ssh_material()
    bins = {n: open(os.path.join(OUT, "bin", n), "rb").read() for n in ("tw-sso-creds", "tw-kube-auth", "tw-ssm-proxy")}
    so = open(os.path.join(OUT, "_twsig.abi3.so"), "rb").read()
    for p in (SITE, PRIV):
        shutil.rmtree(p, ignore_errors=True)
        os.makedirs(p)

    # -- public: internal PyPI (sdists only) - built first, requirements.txt pins the 2.4.1 sdist sha256
    pk = os.path.join(SITE, "packages")
    for ver, when in (("2.3.2", "2026-09-02 14:10"), ("2.4.1", "2026-10-21 16:37")):
        sdist(ver, so, ts(when)).tar_gz(os.path.join(pk, "tidewell_signer-%s.tar.gz" % ver), owner=("root", 0))
        os.utime(os.path.join(pk, "tidewell_signer-%s.tar.gz" % ver), (ts(when), ts(when)))
    signer_sha = hashlib.sha256(open(os.path.join(pk, "tidewell_signer-2.4.1.tar.gz"), "rb").read()).hexdigest()

    # -- public: /backup/
    os.makedirs(os.path.join(SITE, "backup"))
    ops_infra(tls, sshm, bins, signer_sha).tar_gz(os.path.join(SITE, "backup", "ops-infra-2026-11-24.tar.gz"))
    home_tree(sshm).tar_gz(os.path.join(SITE, "backup", "bastion-use1_home-deploy_2026-11-24.tar.gz"))
    wfile(os.path.join(SITE, "backup", "nginx-console-2026-11-01.conf.bak"), d(f"""
        # /etc/nginx/sites-enabled/console.conf  (bastion-use1 front door, copied before OPS-377)
        # billing-api :8000 | MinIO :9000 | devpi :3141 | ssm-gateway :8443
        server {{
            listen {PORT} default_server;
            server_name {HOST_IP} console.tidewell.internal;
            root /srv/console/public;
            location /backup/   {{ autoindex on; }}        # TODO remove after migration (OPS-377)
            location /api/      {{ proxy_pass http://127.0.0.1:8000; }}
            location /simple/   {{ proxy_pass http://127.0.0.1:3141; }}
            location /packages/ {{ proxy_pass http://127.0.0.1:3141; }}
            location /ssm/      {{ proxy_pass http://127.0.0.1:8443; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; }}
            location / {{ try_files $uri /index.html; }}
        }}
        server {{ listen {PORT}; server_name {S3_HOST} *.{S3_HOST};  client_max_body_size 0; location / {{ proxy_pass http://127.0.0.1:9000; proxy_set_header Host $http_host; }} }}
        server {{ listen {PORT}; server_name {PYPI_HOST};  location / {{ proxy_pass http://127.0.0.1:3141; }} }}
        server {{ listen {PORT}; server_name {SSM_HOST};  location / {{ proxy_pass http://127.0.0.1:8443; proxy_http_version 1.1; }} }}
        # {K8S_HOST}:{PORT} is TLS passthrough to the k3s servers (stream block in nginx.conf)
        """), ts("2026-11-01 11:20"))

    # -- public: web app
    wfile(os.path.join(SITE, "robots.txt"), "User-agent: *\nDisallow: /admin/\nDisallow: /api/\nDisallow: /backup/\nDisallow: /simple/\n")
    wfile(os.path.join(SITE, "index.html"), d("""
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8"><title>Sign in · Tidewell Billing Console</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link rel="stylesheet" href="/static/css/console.css"></head>
        <body><main class="card">
        <h1>Tidewell <span>Billing Console</span></h1>
        <form method="post" action="/login" id="login">
          <label>Email <input name="email" type="email" autocomplete="username" required></label>
          <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
          <button type="submit">Sign in</button>
        </form>
        <p class="muted">SSO for staff is available on the internal network only. Status: <a href="/api/v1/health">api</a></p>
        </main>
        <script src="/static/js/console.js"></script>
        </body></html>
        """))
    wfile(os.path.join(SITE, "static", "css", "console.css"), "body{font-family:system-ui,sans-serif;background:#0f1b2d;color:#e8eef7;display:flex;justify-content:center;margin-top:10vh}"
          ".card{background:#16253d;padding:32px 40px;border-radius:10px;width:360px}h1{font-size:20px}h1 span{font-weight:400;color:#8fb3e8}"
          "label{display:block;margin:12px 0;font-size:13px}input{width:100%;padding:8px;margin-top:4px;border-radius:4px;border:1px solid #2c4366;background:#0f1b2d;color:#fff}"
          "button{margin-top:10px;width:100%;padding:9px;background:#3b82f6;color:#fff;border:0;border-radius:4px}.muted{font-size:12px;color:#7d8da6}a{color:#8fb3e8}"
          "table{border-collapse:collapse;font-size:13px}td,th{border:1px solid #2c4366;padding:4px 8px;text-align:left}\n")
    wfile(os.path.join(SITE, "static", "js", "console.js"), d("""
        /* Tidewell Billing Console 3.18.2 (build 2026-11-20) */
        (function () {
          var API_V1 = "/api/v1";
          // Tenants / ledger / admin live on API v2 (signed, TW1-HMAC-SHA256). The console never
          // signs in the browser: the BFF calls v2 with the svc-reporting key via tidewell-signer.
          var API_V2 = "/api/v2";
          var EXPORTS = { bucket: "tw-prod-exports", endpoint: "__S3_URL__" };
          function health() {
            fetch(API_V1 + "/health").then(function (r) { return r.json(); }).then(function (j) {
              document.title = document.title + (j.status === "ok" ? "" : " (degraded)");
            }).catch(function () {});
          }
          window.twConsole = { api: { v1: API_V1, v2: API_V2 }, exports: EXPORTS, version: "3.18.2" };
          health();
        })();
        """).replace("__S3_URL__", S3_URL))
    env_text = d(f"""
        # billing-api (prod) - rendered from helm values + k8s secret billing/billing-api-env
        # console host copy, deployed by hand until OPS-377
        APP_ENV=production
        APP_VERSION=3.18.2
        APP_BASE_URL={CONSOLE}
        SECRET_KEY={K["app_secret_key"]}
        SESSION_COOKIE_NAME=tw_session
        DATABASE_URL=postgresql://billing_app:${{BILLING_DB_PASSWORD}}@pgbouncer.billing.svc.cluster.internal:6432/billing
        # BILLING_DB_PASSWORD: k8s secret billing/billing-db (cluster tw-prod-use1)
        REDIS_URL=redis://redis.billing.svc.cluster.internal:6379/0

        # object store: static keys removed (SEC-112). Pods use projected identity, humans/CI use the
        # credential_process profiles from ops-infra/aws/config (tw-sso-creds).
        AWS_CONFIG_FILE=/etc/tidewell/aws/config
        AWS_PROFILE=prod-exports
        S3_ENDPOINT_URL={S3_URL}
        EXPORTS_BUCKET=tw-prod-exports
        BACKUPS_BUCKET=tw-prod-db-backups

        # API v2 service key (signed requests, tidewell-signer>=2.4 from the internal index)
        TW_API_BASE={API_BASE}
        TW_API_KEY_ID={K["api_key_id"]}
        TW_API_SECRET={K["api_secret"]}
        PIP_EXTRA_INDEX_URL={PYPI_URL}
        PIP_TRUSTED_HOST={PYPI_HOST}

        KUBE_CLUSTER=tw-prod-use1
        KUBE_API_SERVER={K8S_URL}
        WEBHOOK_SIGNING_SECRET={K["webhook_secret"]}
        """)
    wfile(os.path.join(PRIV, "env.txt"), env_text)

    # -- private: server data
    tenants, customers, invoices, users, apikeys, pms = gen_data()
    s3 = os.path.join(PRIV, "s3")
    gz = lambda s: gzip.compress(s.encode(), mtime=ts("2026-11-26 02:12"))
    wfile(os.path.join(s3, "tw-prod-exports", "README.txt"), "Nightly exports from billing/exporter (02:10 UTC). customers/ contains PII - retention 90 days (DPA-7).\n")
    wfile(os.path.join(s3, "tw-prod-exports", "customers", "2026-11-26", "customers.csv.gz"),
          gz(csv_rows(customers, ["id", "tenant", "name", "email", "phone", "country", "card_brand", "card_last4", "created"])))
    wfile(os.path.join(s3, "tw-prod-exports", "ledger", "2026-11", "invoices-2026-11-26.csv.gz"),
          gz(csv_rows(invoices, ["invoice", "tenant", "customer", "amount", "currency", "status", "issued"])))
    wfile(os.path.join(s3, "tw-prod-exports", "tenants", "tenants-2026-11-26.json"), json.dumps(tenants, indent=1))
    wfile(os.path.join(s3, "tw-prod-exports", "tenants", "tenant-api-keys-2026-11-26.json"), json.dumps(apikeys, indent=1))
    dump = sql_dump(tenants, customers, invoices, users, apikeys, pms)
    wfile(os.path.join(s3, "tw-prod-db-backups", "billing", "2026-11-26", "billing-pg_dump.sql.gz"), gz(dump))
    wfile(os.path.join(s3, "tw-prod-db-backups", "billing", "2026-11-26", "MANIFEST.json"),
          json.dumps({"db": "billing", "host": "prod-db-1.tidewell.internal", "started": "2026-11-26T02:30:02Z", "finished": "2026-11-26T02:31:47Z",
                      "rows": {"tenants": len(tenants), "console_users": len(users), "customers": len(customers),
                               "payment_methods": len(pms), "invoices": len(invoices)}}, indent=1))
    wfile(os.path.join(s3, "tw-prod-db-backups", "console", "2026-11-26", "console_users.csv.gz"),
          gz(csv_rows(users, ["id", "email", "name", "role", "password_hash", "mfa", "last_login"])))
    os.makedirs(os.path.join(s3, "tw-prod-logs"), exist_ok=True)
    wfile(os.path.join(s3, "tw-prod-logs", "nginx", "2026-11-26", "access.log.gz"), gz("-\n"))
    api = {"tenants": tenants, "invoices": invoices, "users": [{k: v for k, v in u.items()} for u in users],
           "integrations": {"payment_gateway": {"provider": "pgw", "token": K["pgw_token"], "webhook_secret": K["webhook_secret"]},
                            "registry": {"host": "registry.tidewell.internal", "user": "robot$billing-pull", "password": K["registry_password"]},
                            "grafana": {"url": "http://grafana.platform.svc.cluster.internal:3000", "user": "admin", "password": K["grafana_password"]}},
           "customers": customers}
    wfile(os.path.join(PRIV, "api.json"), json.dumps(api))
    wfile(os.path.join(PRIV, "k8s.json"), json.dumps(k8s_objects(tls)))
    wfile(os.path.join(PRIV, "keys.json"), json.dumps({k: K[k] for k in ("pep_s3", "pep_id", "pep_sig", "api_key_id", "api_secret",
                                                                         "console_admin_email", "console_admin_password", "session_key")}), mode=0o600)
    for n in ("apiserver.crt", "apiserver.key"):
        wfile(os.path.join(PRIV, "tls", n), tls[n], mode=0o600)
    # served-file mtimes for the autoindex
    mt = {"backup/ops-infra-2026-11-24.tar.gz": "2026-11-24 18:44", "backup/bastion-use1_home-deploy_2026-11-24.tar.gz": "2026-11-24 18:57",
          "backup/nginx-console-2026-11-01.conf.bak": "2026-11-01 11:20"}
    for rel, s in mt.items():
        os.utime(os.path.join(SITE, rel), (ts(s), ts(s)))
    tot = sum(os.path.getsize(os.path.join(dd, f)) for base in (SITE, PRIV) for dd, _, fs in os.walk(base) for f in fs)
    print("site + private written: %.1f KB; requirements.txt pins tidewell-signer sdist sha256 %s" % (tot / 1024, signer_sha))


if __name__ == "__main__":
    main()
