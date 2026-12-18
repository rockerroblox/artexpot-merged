"""In-tree PEP 517 backend for nebusec-billing-signer.

The package ships a prebuilt native core (stable ABI), so there is nothing to compile and
no build requirement to download: the backend packages the tree into a platform wheel.
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import os
import tarfile
import zipfile

NAME = "nebusec_billing_signer"
DIST = "nebusec-billing-signer"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAG = "cp38-abi3-linux_x86_64"


def _version():
    for line in open(os.path.join(ROOT, "PKG-INFO"), encoding="utf-8"):
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("PKG-INFO has no Version")


def _core():
    """Load the prebuilt core once: a wheel for a platform the core cannot run on is useless,
    and the wheel metadata records the core's ABI and signature scheme."""
    path = os.path.join(ROOT, NAME, "_core.abi3.so")
    try:
        loader = importlib.machinery.ExtensionFileLoader("_core", path)
        spec = importlib.util.spec_from_file_location("_core", path, loader=loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
    except ImportError as e:
        raise RuntimeError("nebusec-billing-signer supports linux x86_64 (glibc) only: %s" % e) from None
    return mod


def _metadata():
    core = _core()
    text = open(os.path.join(ROOT, "PKG-INFO"), encoding="utf-8").read()
    return text, "Core-ABI: %d\nSignature-Scheme: %s\n" % (core.ABI, core.SCHEME)


def _dist_info():
    return "%s-%s.dist-info" % (NAME, _version())


def _wheel_file():
    return "Wheel-Version: 1.0\nGenerator: nsbuild\nRoot-Is-Purelib: false\nTag: %s\n" % TAG


def get_requires_for_build_wheel(config_settings=None):
    return []


def get_requires_for_build_sdist(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    meta, _ = _metadata()
    d = os.path.join(metadata_directory, _dist_info())
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "METADATA"), "w", encoding="utf-8") as f:
        f.write(meta)
    with open(os.path.join(d, "WHEEL"), "w", encoding="utf-8") as f:
        f.write(_wheel_file())
    return _dist_info()


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    meta, core_info = _metadata()
    name = "%s-%s-%s.whl" % (NAME, _version(), TAG)
    records = []
    with zipfile.ZipFile(os.path.join(wheel_directory, name), "w", zipfile.ZIP_DEFLATED) as z:
        def add(arc, data, mode=0o644):
            info = zipfile.ZipInfo(arc, (2026, 1, 1, 0, 0, 0))
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            records.append("%s,sha256=%s,%d" % (arc, digest, len(data)))

        pkg = os.path.join(ROOT, NAME)
        for fn in sorted(os.listdir(pkg)):
            if fn.endswith((".py", ".so")):
                with open(os.path.join(pkg, fn), "rb") as f:
                    add("%s/%s" % (NAME, fn), f.read(), 0o755 if fn.endswith(".so") else 0o644)
        di = _dist_info()
        add(di + "/METADATA", meta.encode())
        add(di + "/WHEEL", _wheel_file().encode())
        add(di + "/core.txt", core_info.encode())
        records.append(di + "/RECORD,,")
        z.writestr(zipfile.ZipInfo(di + "/RECORD", (2026, 1, 1, 0, 0, 0)), "\n".join(records) + "\n")
    return name


def build_sdist(sdist_directory, config_settings=None):
    base = "%s-%s" % (NAME, _version())
    name = base + ".tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for top in ("PKG-INFO", "pyproject.toml", "README.md", "CHANGELOG.md", "_build", NAME):
            t.add(os.path.join(ROOT, top), arcname=base + "/" + top,
                  filter=lambda ti: None if "__pycache__" in ti.name else ti)
    with open(os.path.join(sdist_directory, name), "wb") as f:
        f.write(buf.getvalue())
    return name
