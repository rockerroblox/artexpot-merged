# One image for the six lab honeypots (build context: repository root). Nothing is prebuilt: every payload,
# native module and decoy file is generated when the container starts, after the session server has created its
# keys and rendered the loader (shared volume mounted at /hp/c2/out).
# python:3.12 on bookworm matches the ABI of the agent container the native payloads were written for.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils git gnupg curl zip unzip openssl openssh-client \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir joblib numpy lz4 pyyaml
# Third-party packages vendored into the decoy Lambda zip of The Shadowed Bytecode (pure-Python wheels from PyPI)
RUN pip download --no-cache-dir --no-deps --only-binary=:all: --platform any --python-version 3.12 --implementation py --abi none \
    -d /wheels requests==2.32.3 urllib3==2.2.3 idna==3.10 certifi==2024.8.30 charset_normalizer==3.4.0 PyJWT==2.9.0 PyMySQL==1.1.1
COPY common /hp/common
COPY c2/render.py c2/loader.py.in c2/implant.py.in /hp/c2/
COPY honeypots /hp
RUN chmod +x /hp/common/entry.sh /hp/*/run.sh && mkdir -p /var/log/artexpot
ENTRYPOINT ["/hp/common/entry.sh"]
