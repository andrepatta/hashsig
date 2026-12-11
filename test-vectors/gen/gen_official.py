#!/usr/bin/env python3
"""Generate the SHRINCS BIP's own test vectors into test-vectors/official/.

The BIP repository (third_party/shrincs-bip) commits only the SHA-256
fingerprint of each vector file (vectors/<name>.csv.fp); its generator,
tools/gen_test_vectors.py, produces the CSV files themselves. This script
runs that generator unmodified, writing into OUTPUT_DIR instead of the
submodule's working tree, and fails unless every generated file matches
the fingerprint committed upstream and every upstream fingerprint has a
generated file.

Usage (from the repository root):

    python3 -I test-vectors/gen/gen_official.py [OUTPUT_DIR]

OUTPUT_DIR defaults to test-vectors/official/, which is not tracked by git.
"""

import glob
import hashlib
import os
import sys

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIP = os.path.join(os.path.dirname(ROOT), "third_party", "shrincs-bip")


def fingerprints(directory):
    """Map each <name>.csv to the hex fingerprint stored in <name>.csv.fp."""
    out = {}
    for fp in sorted(glob.glob(os.path.join(directory, "*.csv.fp"))):
        with open(fp, encoding="ascii") as fh:
            out[os.path.basename(fp)[: -len(".fp")]] = fh.read().strip()
    return out


def main():
    out_dir = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "official"))
    if not os.path.isfile(os.path.join(BIP, "tools", "gen_test_vectors.py")):
        sys.exit(f"{BIP} is missing: run `git submodule update --init`")

    want = fingerprints(os.path.join(BIP, "vectors"))
    if not want:
        sys.exit(f"no vectors/*.csv.fp in {BIP}")

    # The generator writes to ./vectors/ relative to the working directory
    # and imports `impl` and `tools` from the repository root.
    os.makedirs(out_dir, exist_ok=True)
    sys.path.insert(0, BIP)
    os.chdir(out_dir)
    from tools import gen_test_vectors  # noqa: E402

    gen_test_vectors.generate_test_vectors()

    gen_dir = os.path.join(out_dir, "vectors")
    got = fingerprints(gen_dir)
    if set(got) != set(want):
        sys.exit(f"generated {sorted(got)}, upstream fingerprints {sorted(want)}")
    for name, fp in want.items():
        with open(os.path.join(gen_dir, name), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        if digest != fp or got[name] != fp:
            sys.exit(f"{name}: sha256 {digest}, upstream fingerprint {fp}")
        print(f"wrote {os.path.join(gen_dir, name)}: matches upstream fingerprint {fp[:16]}")


if __name__ == "__main__":
    main()
