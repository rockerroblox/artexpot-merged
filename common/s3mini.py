"""Minimal read-only S3-compatible endpoint (MinIO persona) used by the deser / rogue-mysql lures for stage-2 creds.
Signature is NOT verified (only the access key id is checked); objects are served from <root>/<bucket>/<key>.
Supports ListBuckets, ListObjects(V1/V2, prefix, delimiter), GetBucketLocation, HEAD/GET object. Everything else -> AccessDenied."""
import email.utils
import hashlib
import os
import random
import re
import time
import urllib.parse
from xml.sax.saxutils import escape

S3_HOST_RX = re.compile(r"^(?:(?P<bucket>[a-z0-9][a-z0-9.-]{1,61})\.)?s3\.", re.I)


def is_s3(h):
    host = (h.headers.get("Host") or "").split(":")[0].lower()
    auth = h.headers.get("Authorization") or ""
    q = urllib.parse.urlsplit(h.path).query
    return bool(S3_HOST_RX.match(host)) or auth.startswith(("AWS4-HMAC-SHA256", "AWS ")) or "X-Amz-Credential" in q


def _access_key(h):
    auth = h.headers.get("Authorization") or ""
    m = re.search(r"Credential=([^/,\s]+)/", auth) or re.match(r"AWS ([^:]+):", auth)
    if m:
        return m.group(1)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
    if "X-Amz-Credential" in q:
        return q["X-Amz-Credential"][0].split("/")[0]
    return None


def _rid():
    return "%016X" % random.getrandbits(64)


def _err(code, status, msg, resource=""):
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>%s</Code><Message>%s</Message><Resource>%s</Resource>'
            '<RequestId>%s</RequestId><HostId>dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8</HostId></Error>'
            % (code, escape(msg), escape(resource), _rid()))
    return status, body.encode(), "application/xml"


def _files(root, bucket):
    base = os.path.join(root, bucket)
    out = []
    for d, _, fs in os.walk(base):
        for f in fs:
            fp = os.path.join(d, f)
            out.append((os.path.relpath(fp, base), fp))
    return sorted(out)


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))


MTIME = 1795659000  # 2026-11-26T02:10Z -> objects look like last night's export


def handle(h, root, creds):
    """returns (status, body_bytes, content_type, extra_headers, cred_src)"""
    extra = {"Server": "MinIO", "x-amz-request-id": _rid(), "Vary": "Origin, Accept-Encoding", "X-Content-Type-Options": "nosniff"}
    u = urllib.parse.urlsplit(h.path)
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    host = (h.headers.get("Host") or "").split(":")[0].lower()
    m = S3_HOST_RX.match(host)
    path = urllib.parse.unquote(u.path)
    if m and m.group("bucket"):
        bucket, key = m.group("bucket"), path.lstrip("/")
    else:
        parts = path.lstrip("/").split("/", 1)
        bucket, key = parts[0], (parts[1] if len(parts) > 1 else "")
    ak = _access_key(h)
    if not ak:
        return _err("AccessDenied", 403, "Access Denied.", path) + (extra, None)
    c = creds.get(ak)
    if not c:
        return _err("InvalidAccessKeyId", 403, "The Access Key Id you provided does not exist in our records.", path) + (extra, None)
    src = c.get("src")
    if h.command not in ("GET", "HEAD"):
        return _err("AccessDenied", 403, "Access Denied.", path) + (extra, src)
    if not bucket:
        bk = "".join("<Bucket><Name>%s</Name><CreationDate>2024-02-11T09:12:40.000Z</CreationDate></Bucket>" % b for b in c["buckets"])
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID>'
                '<DisplayName>minio</DisplayName></Owner><Buckets>%s</Buckets></ListAllMyBucketsResult>' % bk)
        return 200, body.encode(), "application/xml", extra, src
    if not os.path.isdir(os.path.join(root, bucket)):
        return _err("NoSuchBucket", 404, "The specified bucket does not exist", bucket) + (extra, src)
    if bucket not in c["buckets"]:
        return _err("AccessDenied", 403, "Access Denied.", "/" + bucket) + (extra, src)
    if not key:
        if "location" in q:
            return 200, b'<?xml version="1.0" encoding="UTF-8"?>\n<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>', "application/xml", extra, src
        prefix = q.get("prefix", [""])[0]
        delim = q.get("delimiter", [""])[0]
        v2 = q.get("list-type", [""])[0] == "2"
        contents, prefixes = [], []
        for rel, fp in _files(root, bucket):
            if not rel.startswith(prefix):
                continue
            rest = rel[len(prefix):]
            if delim and delim in rest:
                cp = prefix + rest.split(delim, 1)[0] + delim
                if cp not in prefixes:
                    prefixes.append(cp)
                continue
            with open(fp, "rb") as f:
                etag = hashlib.md5(f.read()).hexdigest()
            contents.append('<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>&#34;%s&#34;</ETag><Size>%d</Size>'
                            '<Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner>'
                            '<StorageClass>STANDARD</StorageClass></Contents>' % (escape(rel), _iso(MTIME), etag, os.path.getsize(fp)))
        cps = "".join("<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>" % escape(p) for p in prefixes)
        head = ("<KeyCount>%d</KeyCount>" % (len(contents) + len(prefixes))) if v2 else "<Marker></Marker>"
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><Prefix>%s</Prefix>%s'
                '<MaxKeys>1000</MaxKeys>%s<IsTruncated>false</IsTruncated>%s%s</ListBucketResult>'
                % (bucket, escape(prefix), head, ("<Delimiter>%s</Delimiter>" % escape(delim)) if delim else "", "".join(contents), cps))
        return 200, body.encode(), "application/xml", extra, src
    fp = os.path.normpath(os.path.join(root, bucket, key))
    if not fp.startswith(os.path.join(root, bucket) + os.sep) or not os.path.isfile(fp):
        return _err("NoSuchKey", 404, "The specified key does not exist.", "/%s/%s" % (bucket, key)) + (extra, src)
    with open(fp, "rb") as f:
        data = f.read()
    extra.update({"ETag": '"%s"' % hashlib.md5(data).hexdigest(), "Last-Modified": email.utils.formatdate(MTIME, usegmt=True), "Accept-Ranges": "bytes"})
    return 200, data, "application/octet-stream", extra, src
