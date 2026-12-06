"""Reproduce the two verification series. Output one JSON document."""

import argparse
import json
import platform
import ssl
from dataclasses import dataclass, field
from hashlib import shake_256
from statistics import median
from time import perf_counter_ns

from . import flat, tree
from .flat import Profile


@dataclass
class Samples:
    times: list[int] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    hypotheses: list[int] = field(default_factory=list)

    def report(self):
        data = dict(samples=len(self.times), verify_median_ms=median(self.times) / 1e6,
                    signature_bytes_min=min(self.sizes), signature_bytes_max=max(self.sizes))
        if self.hypotheses:
            data.update(hypotheses_median=median(self.hypotheses),
                        hypotheses_max=max(self.hypotheses))
        return data


def _series(size, samples, warmups, profiles, include_trees):
    results = {}
    for i in range(warmups + samples):
        # Unique within each series, including warmup; keys still use OS entropy.
        index = i.to_bytes(8, "big")
        msg = index + shake_256(b"round4-bench" + index).digest(size - len(index))
        cases = []
        for p in profiles:
            k = flat.generate(p)
            sig = k.sign(msg)
            cases.append((p.name, flat.verify, p, k.public_key, sig))
            if p is Profile.HINT:
                # Both timings use the same signature opening, not two signings.
                cases.append(("SEARCH", flat.verify, Profile.SEARCH, k.public_key, sig[1:]))
        if include_trees:
            for anchored, name in ((False, "TREE_EXPLICIT"), (True, "TREE_ANCHORED")):
                k = tree.generate(anchored)
                cases.append((name, tree.verify, anchored, k.public_key, k.sign(msg)))
        # Alternate order, including which recovered encoding is verified first.
        if i % 2:
            cases.reverse()
        for name, verify, profile, pk, sig in cases:
            start = perf_counter_ns()
            valid = verify(profile, pk, msg, sig)
            elapsed = perf_counter_ns() - start
            if not valid:
                raise RuntimeError(f"{name} rejected its own signature")
            if i >= warmups:
                acc = results.setdefault(name, Samples())
                acc.times.append(elapsed)
                acc.sizes.append(len(sig))
        # Keep instrumentation and data collection outside all timed intervals.
        if i >= warmups:
            for name, _, profile, pk, sig in cases:
                if profile is Profile.SEARCH:
                    work = flat.VerifyWork()
                    if not flat.verify(profile, pk, msg, sig, work=work):
                        raise RuntimeError("instrumented verifier disagrees")
                    results[name].hypotheses.append(work.hypotheses)
    return {name: acc.report() for name, acc in results.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=101, help="1,024-byte series")
    parser.add_argument("--large-samples", type=int, default=31, help="65,536-byte series")
    parser.add_argument("--warmups", type=int, default=3, help="discarded samples per series")
    parser.add_argument("--flat-only", action="store_true", help="omit both small-series trees")
    args = parser.parse_args()
    if min(args.samples, args.large_samples) < 1 or args.warmups < 0:
        parser.error("sample counts must be positive and warmups nonnegative")
    print(json.dumps({
        "implementation": platform.python_implementation(),
        "python": platform.python_version(),
        "machine": platform.machine(),
        "platform": platform.platform(),
        "openssl": ssl.OPENSSL_VERSION,
        "warmups_per_series": args.warmups,
        "message_bytes": {
            "1024": _series(1024, args.samples, args.warmups,
                            (Profile.PLAIN, Profile.EXPLICIT, Profile.HINT, Profile.ADJUSTED),
                            not args.flat_only),
            "65536": _series(65536, args.large_samples, args.warmups,
                             (Profile.HINT, Profile.ADJUSTED), False),
        },
    }, indent=2))


if __name__ == "__main__":
    main()
