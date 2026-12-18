"""Command line:

    python -m nebusec_billing_signer get /api/v2/staff/payouts
    python -m nebusec_billing_signer sign GET /api/v2/staff/payouts

The service name comes from --service (default svc-ci).
"""
import argparse
import json
import sys

from . import __version__
from .client import ApiError, Signer
from .signer import sign_request


def main(argv=None):
    p = argparse.ArgumentParser(prog="nebusec_billing_signer", description="NebuSec Finance API signer %s" % __version__)
    p.add_argument("--service", default="svc-ci")
    p.add_argument("--role", default="staff")
    sub = p.add_subparsers(dest="cmd")
    g = sub.add_parser("get", help="signed GET, prints the JSON response")
    g.add_argument("path")
    s = sub.add_parser("sign", help="print the signature headers for a request")
    s.add_argument("method")
    s.add_argument("path")
    sub.add_parser("version")
    args = p.parse_args(argv)
    if args.cmd == "get":
        try:
            print(json.dumps(Signer(args.service, role=args.role).get(args.path), indent=2))
        except ApiError as e:
            sys.exit(str(e))
    elif args.cmd == "sign":
        for k, v in sign_request(args.service, args.method.upper(), args.path).items():
            print("%s: %s" % (k, v))
    elif args.cmd == "version":
        print(__version__)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
