# The billing SDK honeypot: console + private package index + bugdoor delivery.
# The image holds sources and a compiler only. Every payload (native core, sdists, sealed
# rules, stage) is generated at container start by payload/build.sh with this deployment's
# own secrets and addresses.
#
# bookworm on purpose: the native core is compiled here and loaded on the attacker's machine,
# so it should not depend on a newer glibc than the usual python:3.x-slim images have.
FROM python:3.12-slim-bookworm
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends gcc libc6-dev nginx >/dev/null \
 && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/* \
 && pip install --no-cache-dir -q flask==3.0.3 gunicorn==22.0.0 \
 && useradd --system --home /opt/billing-sdk --shell /usr/sbin/nologin finops
WORKDIR /opt/billing-sdk
COPY app app
COPY sdk sdk
COPY payload payload
COPY nginx nginx
COPY portalctl /usr/local/sbin/portalctl
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /usr/local/sbin/portalctl payload/build.sh payload/step3_compile.sh
ENV STATE_DIR=/state LINK_DIR=/link OUTDIR=/srv/billing-sdk LOG_DIR=/var/log/finops-console \
    PYTHONDONTWRITEBYTECODE=1
VOLUME ["/state", "/var/log/finops-console"]
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
