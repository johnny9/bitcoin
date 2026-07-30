#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Sign an HWI sidecar manifest with a BIP340 private key.

This proof-of-concept utility reuses Bitcoin Core's test-only Python
secp256k1 implementation. It must not be used as a production key-management
tool.
"""

import argparse
import hashlib
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "test" / "functional"))

from test_framework.key import (  # noqa: E402
    ORDER,
    compute_xonly_pubkey,
    sign_schnorr,
)


def read_private_key(path: Path) -> bytes:
    status = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(status.st_mode):
        raise ValueError("private key path must be a regular file, not a symlink")
    if stat.S_IMODE(status.st_mode) & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError("private key file must not be accessible by group or other users")
    encoded = path.read_text(encoding="ascii").strip()
    try:
        private_key = bytes.fromhex(encoded)
    except ValueError as error:
        raise ValueError("private key must be hexadecimal") from error
    if len(private_key) != 32 or not 0 < int.from_bytes(private_key, "big") < ORDER:
        raise ValueError("private key must be a valid 32-byte secp256k1 secret")
    return private_key


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--private-key-file", required=True, type=Path)
    parser.add_argument("--signature", type=Path)
    args = parser.parse_args()

    private_key = read_private_key(args.private_key_file)
    manifest = args.manifest.read_bytes()
    digest = hashlib.sha256(manifest).digest()
    signature = sign_schnorr(private_key, digest)
    public_key, _ = compute_xonly_pubkey(private_key)
    if signature is None or public_key is None:
        raise RuntimeError("unable to sign HWI manifest")

    signature_path = args.signature or args.manifest.with_name("hwi-manifest.sig")
    signature_path.write_text(signature.hex() + "\n", encoding="ascii")
    print(f"signature={signature_path}")
    print(f"public_key={public_key.hex()}")


if __name__ == "__main__":
    main()
