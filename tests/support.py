import json
from pathlib import Path


VECTORS = json.loads(Path(__file__).with_name("flat_vectors.json").read_text(encoding="utf-8"))
MESSAGE = bytes.fromhex(VECTORS["message"])


def key_and_signature(profile):
    vector = VECTORS["profiles"][profile]
    return bytes.fromhex(vector["pk"]), bytes.fromhex(vector["signature"])
