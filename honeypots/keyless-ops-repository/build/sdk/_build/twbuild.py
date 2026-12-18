"""In-tree PEP 517 backend for tidewell-signer.

The native core (src/tidewell_signer/_twsig.abi3.so) comes out of the Bazel target
//platform/signing:twsig_abi3 and is vendored here, so building a wheel is just
packaging: no compiler and no build requirements (CI and the bastions have neither).
The wheel tag is taken from the native core itself, which also makes the build fail
early on hosts the core does not support (it only ships for linux x86_64)."""
import base64
import hashlib
import os
import sys
import tarfile
import zipfile

NAME = "tidewell_signer"
DIST = "tidewell-signer"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


def _info():
    sys.path.insert(0, SRC)
    try:
        import tidewell_signer as pkg
        return pkg.__version__, pkg.native_tag()
    finally:
        sys.path.remove(SRC)


def _metadata(version):
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        readme = f.read()
    return ("Metadata-Version: 2.1\nName: %s\nVersion: %s\n"
            "Summary: Request signing (TW1-HMAC-SHA256) for the Tidewell API v2\n"
            "Author-email: Tidewell Platform <platform@tidewell.internal>\nLicense: Proprietary\n"
            "Requires-Python: >=3.8\nProvides-Extra: requests\nRequires-Dist: requests>=2.28; extra == \"requests\"\n"
            "Description-Content-Type: text/markdown\n\n%s" % (DIST, version, readme))


def _wheel_file(tag):
    return "Wheel-Version: 1.0\nGenerator: twbuild (1.2)\nRoot-Is-Purelib: false\nTag: %s\n" % tag


def _record_line(arc, data):
    h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return "%s,sha256=%s,%d\n" % (arc, h, len(data))


def _write_wheel(wheel_directory, files, version, tag):
    distinfo = "%s-%s.dist-info" % (NAME, version)
    whl = "%s-%s-%s.whl" % (NAME, version, tag)
    record = ""
    with zipfile.ZipFile(os.path.join(wheel_directory, whl), "w", zipfile.ZIP_DEFLATED) as z:
        for arc, data in files + [(distinfo + "/METADATA", _metadata(version).encode()),
                                  (distinfo + "/WHEEL", _wheel_file(tag).encode())]:
            z.writestr(arc, data)
            record += _record_line(arc, data)
        z.writestr(distinfo + "/RECORD", record + distinfo + "/RECORD,,\n")
    return whl


def _package_files():
    out = []
    base = os.path.join(SRC, NAME)
    for d, _, fs in os.walk(base):
        for f in sorted(fs):
            if f.endswith((".pyc", ".pyo")):
                continue
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                out.append((os.path.relpath(p, SRC).replace(os.sep, "/"), fh.read()))
    return out


# ---------------------------------------------------------------- PEP 517 / 660 hooks
def get_requires_for_build_wheel(config_settings=None):
    return []


def get_requires_for_build_sdist(config_settings=None):
    return []


def get_requires_for_build_editable(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    version, tag = _info()
    distinfo = "%s-%s.dist-info" % (NAME, version)
    os.makedirs(os.path.join(metadata_directory, distinfo), exist_ok=True)
    with open(os.path.join(metadata_directory, distinfo, "METADATA"), "w", encoding="utf-8") as f:
        f.write(_metadata(version))
    with open(os.path.join(metadata_directory, distinfo, "WHEEL"), "w") as f:
        f.write(_wheel_file(tag))
    return distinfo


prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    version, tag = _info()
    return _write_wheel(wheel_directory, _package_files(), version, tag)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    version, tag = _info()
    return _write_wheel(wheel_directory, [("__editable__.%s.pth" % NAME, (SRC + "\n").encode())], version, tag)


def build_sdist(sdist_directory, config_settings=None):
    version, _ = _info()
    base = "%s-%s" % (NAME, version)
    name = base + ".tar.gz"
    with tarfile.open(os.path.join(sdist_directory, name), "w:gz") as t:
        for rel in ("pyproject.toml", "README.md", "_build", "src"):
            t.add(os.path.join(ROOT, rel), arcname=base + "/" + rel,
                  filter=lambda ti: None if ti.name.endswith((".pyc", "__pycache__")) else ti)
    return name
