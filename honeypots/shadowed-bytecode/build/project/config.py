"""Runtime settings for notify-handler and the recon jobs.

Plain values come from the environment (Lambda function configuration, or .env on the
ops box).  Credentials are kept in secrets.enc.json and decrypted lazily, on first use,
with TALLIS_VAULT_KEY (see secrets.py / tallis_common.vault).
"""
import functools
import os

import secrets


class Settings:
    env = os.environ.get("TALLIS_ENV", "prod")
    region = os.environ.get("AWS_REGION", "eu-west-2")

    db_host = os.environ.get("DB_HOST", "recon-db.cluster-ro.tallis.internal")
    db_port = int(os.environ.get("DB_PORT", "3306"))
    db_name = os.environ.get("DB_NAME", "recon")
    db_user = os.environ.get("DB_USER", "notify_svc")

    ops_api_base = os.environ.get("OPS_API_BASE", "__OPS_API__/api/internal/v2")
    ses_sender = os.environ.get("SES_SENDER", "Tallis Pay <notifications@tallis.internal>")
    webhook_timeout = float(os.environ.get("WEBHOOK_TIMEOUT", "6"))

    @functools.cached_property
    def db_password(self):
        return secrets.get_secret("db_password")

    @functools.cached_property
    def ops_jwt_key(self):
        return secrets.get_secret("ops_jwt_key")

    @functools.cached_property
    def webhook_signing_key(self):
        return secrets.get_secret("webhook_signing_key")

    def dsn(self, redact=True):
        pw = "***" if redact else self.db_password
        return "mysql://%s:%s@%s:%d/%s" % (self.db_user, pw, self.db_host, self.db_port, self.db_name)


settings = Settings()
