"""Verify the frozen public ADJUSTED fixture: python3 -m examples.verify_vector."""

import json
from pathlib import Path

from otscert import core


def main() -> None:
    fixture_path = Path(__file__).resolve().parents[1] / "tests" / "flat_vectors.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    vector = fixture["profiles"]["ADJUSTED"]
    public_key = bytes.fromhex(vector["pk"])
    message = bytes.fromhex(fixture["message"])
    signature = bytes.fromhex(vector["signature"])

    if not core.verify(public_key, message, signature):
        raise SystemExit("ADJUSTED fixture failed verification")

    print(f"Verified key ID: {public_key.hex()}")
    print(f"Raw lengths (bytes): public key={len(public_key)}, "
          f"message={len(message)}, signature={len(signature)}")


if __name__ == "__main__":
    main()
