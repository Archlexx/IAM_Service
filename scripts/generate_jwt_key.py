"""Generate a JWT signing key for the IAM service.

Usage:
    python scripts/generate_jwt_key.py                       # ES256 into keys/jwt/es256-<yyyymmdd>.pem
    python scripts/generate_jwt_key.py --alg RS256 --kid rsa-2026-05
    python scripts/generate_jwt_key.py --stdout              # print PEM (e.g. to create a Kubernetes Secret)

Rotation: add the new key next to the current one, deploy, then set JWT_ACTIVE_KEY_ID to the new kid.
Remove the old file once JWT_ACCESS_TOKEN_EXPIRE_MINUTES have elapsed.
"""

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.keys import (  # noqa: E402
    generate_private_key,
    serialize_private_key,
    validate_kid,
    write_key_exclusively,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alg", choices=["ES256", "RS256"], default="ES256")
    parser.add_argument("--kid", help="Key id (default: <alg>-<yyyymmdd>)")
    parser.add_argument("--out", default="keys/jwt", help="Directory for <kid>.pem (default: keys/jwt)")
    parser.add_argument("--stdout", action="store_true", help="Print the PEM instead of writing a file")
    args = parser.parse_args()

    kid = validate_kid(args.kid or f"{args.alg.lower()}-{datetime.now(timezone.utc):%Y%m%d}")
    pem = serialize_private_key(generate_private_key(args.alg))

    if args.stdout:
        sys.stdout.write(pem.decode())
        print(f"# kid: {kid}", file=sys.stderr)
        return 0

    path = Path(args.out) / f"{kid}.pem"
    if not write_key_exclusively(path, pem):
        print(f"Refusing to overwrite existing key {path}", file=sys.stderr)
        return 1

    print(f"Created {path} (kid={kid}, alg={args.alg})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
