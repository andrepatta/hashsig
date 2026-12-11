#!/usr/bin/env python3
"""Generate test-vectors/*.json from the SHRINCS BIP reference implementation.

Every expected value in the emitted files is computed by
third_party/shrincs-bip/impl/shrincs.py, the executable specification that
accompanies the SHRINCS BIP draft. Nothing here is computed by the Go
implementation: the Go tests check Go output against these files.

Usage (from the repository root):

    python3 -I test-vectors/gen/gen_vectors.py [OUTPUT_DIR]

OUTPUT_DIR defaults to test-vectors/. The script is deterministic: every
seed, message and randomizer is derived from a fixed label with SHA-256.
"""

import contextlib
import hashlib
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIP = os.path.join(os.path.dirname(ROOT), "third_party", "shrincs-bip")
sys.path.insert(0, os.path.join(BIP, "impl"))

import shrincs as s  # noqa: E402

BIP_COMMIT = subprocess.run(
    ["git", "-C", BIP, "rev-parse", "--short=12", "HEAD"],
    check=True, capture_output=True, text=True,
).stdout.strip()

SOURCE = (
    f"SHRINCS BIP draft v0.2.0 (SHRINCS/shrincs-bip at {BIP_COMMIT}), "
    "reference implementation impl/shrincs.py"
)


def det(label: str, n: int) -> bytes:
    """Deterministic pseudo-random bytes for test inputs."""
    out = b""
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{ctr}".encode()).digest()
        ctr += 1
    return out[:n]


def hx(b) -> str:
    return bytes(b).hex()


@contextlib.contextmanager
def patched(name, replacement):
    """Temporarily replace a reference-implementation function, the way the
    BIP repository's own tests and vector generator do, to produce
    signatures an honest signer never emits."""
    original = getattr(s, name)
    setattr(s, name, replacement)
    try:
        yield
    finally:
        setattr(s, name, original)


def write(out_dir, name, primitive, description, cases):
    doc = {
        "primitive": primitive,
        "description": description,
        "source": SOURCE,
        "cases": cases,
    }
    path = os.path.join(out_dir, name)
    with open(path, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"wrote {path}: {len(cases)} cases", file=sys.stderr)


# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

CONSTANT_NAMES = [
    "WOTS_C_CHAIN_BITS", "WOTS_TW_CHAIN_BITS", "SPHX_LAYER_COUNT",
    "SPHX_XMSS_HEIGHT", "SPHX_FORS_HEIGHT", "SPHX_FORS_COUNT", "FXMSS_HEIGHT",
    "BXMSS_MAX_DEPTH", "FXMSS_INDEX_BITS",
    "WOTS_TW_CHAIN_COUNT1", "WOTS_TW_CHECKSUM_MAX", "WOTS_TW_CHAIN_COUNT2",
    "WOTS_TW_CHAIN_COUNT", "WOTS_TW_CHAINS_SIZE", "WOTS_C_CHAIN_COUNT",
    "WOTS_C_CHAINS_SIZE", "WOTS_C_CONSTANT_SUM", "SPHX_XMSS_SIGNATURE_SIZE",
    "HYPERTREE_SIGNATURE_SIZE", "FXMSS_SIGNATURE_SIZE_MIN",
    "FXMSS_SIGNATURE_SIZE_MAX", "SHRINCS_SF_SIGNATURE_SIZE_MIN",
    "SHRINCS_SF_SIGNATURE_SIZE_MAX", "FORS_DIGEST_SIZE", "FORS_SIGNATURE_SIZE",
    "SPHX_TREE_INDEX_BITS", "SPHX_DIGEST_TREE_INDEX_SIZE",
    "SPHX_DIGEST_LEAF_INDEX_SIZE", "SPHX_DIGEST_PREFIX_SIZE",
    "SPHX_SIGNATURE_SIZE", "SHRINCS_SL_SIGNATURE_SIZE",
    "FXMSS_SHAPE_UNBALANCED", "FXMSS_SHAPE_BALANCED",
    "SL_WOTS_TW_HASH", "SL_WOTS_TW_PK", "SL_XMSS_TREE", "SL_FORS_TREE",
    "SL_FORS_ROOTS", "SL_WOTS_TW_PRF", "SL_FORS_PRF", "SF_WOTS_C_HASH",
    "SF_WOTS_C_PK", "SF_FXMSS_TREE", "SF_WOTS_C_PRF", "SF_WOTS_C_GRIND",
]


def gen_constants():
    return [{"name": n, "value": getattr(s, n)} for n in CONSTANT_NAMES]


# ---------------------------------------------------------------------------
# hash.json: utilities, ADRS, tweakable hashes, PRFs, message digests
# ---------------------------------------------------------------------------

def gen_hash():
    cases = []
    pk_seed = det("hash/pk_seed", 16)
    sk_seed = det("hash/sk_seed", 16)
    sk_prf = det("hash/sk_prf", 16)

    # base_2b, including the short-input zero-padding rule.
    for i, (xlen, b, out_len) in enumerate([
        (16, 4, 32), (17, 13, 10), (3, 13, 2), (2, 13, 2), (5, 9, 4),
        (1, 4, 3), (0, 8, 2), (32, 4, 32), (4, 1, 32), (9, 64, 1),
    ]):
        x = det(f"hash/base_2b/{i}", xlen)
        cases.append({"name": f"base_2b/{i}", "kind": "base_2b", "x": hx(x),
                      "b": b, "out_len": out_len,
                      "expected": s.base_2b(x, b, out_len)})

    # The BIP repository's base_2b unit-test table (tests/unit/test_base2b.py):
    # leading-bit selection, zero padding of short inputs, single bytes at
    # b > 8, byte-aligned widths, and widths that straddle byte boundaries.
    # The reference implementation must reproduce each listed result.
    for label, xhex, b, out_len, want in [
        ("all_ones", "ff", 3, 2, [7, 7]),
        ("low_bits_zero", "f8", 3, 2, [7, 6]),
        ("leading_zeros", "01", 1, 3, [0, 0, 0]),
        ("empty_input", "", 4, 4, [0, 0, 0, 0]),
        ("high_bit_set", "80", 4, 4, [8, 0, 0, 0]),
        ("01_b32", "01", 32, 1, [0x01000000]),
        ("ab_b16", "ab", 16, 2, [0xab00, 0]),
        ("ff_b16", "ff", 16, 1, [0xff00]),
        ("nibbles_ff00", "ff00", 4, 8, [15, 15, 0, 0, 0, 0, 0, 0]),
        ("nibbles_8040", "8040", 4, 5, [8, 0, 4, 0, 0]),
        ("one_word", "070b", 16, 1, [1803]),
        ("one_triplet", "deadbe", 24, 1, [0xdeadbe]),
        ("one_dword", "deadbeef", 32, 1, [0xdeadbeef]),
        ("two_dwords", "b53ecd71a846e29f", 32, 2, [0xb53ecd71, 0xa846e29f]),
        ("three_dwords", "b53ecd71a846e29f5c0df360", 32, 3, [0xb53ecd71, 0xa846e29f, 0x5c0df360]),
        ("four_triplets", "b53ecd71a846e29f5c0df360", 24, 4, [0xb53ecd, 0x71a846, 0xe29f5c, 0xdf360]),
        ("eight_bytes_b24", "b53ecd71a846e29f", 24, 3, [0xb53ecd, 0x71a846, 0xe29f00]),
        ("five_bytes_b16", "b53ecd71a8", 16, 3, [0xb53e, 0xcd71, 0xa800]),
        ("six_bytes_b16", "b53ecd71a846", 16, 4, [0xb53e, 0xcd71, 0xa846, 0]),
        ("short_b5", "80", 5, 5, [16, 0, 0, 0, 0]),
        ("short_b11", "b53ecd", 11, 4, [0x5a9, 0x7b3, 0x200, 0]),
        ("33_bits_b11", "b53ecd71", 11, 3, [0x5a9, 0x7b3, 0x2e2]),
        ("short_b13", "deadbeef", 13, 5, [0x1bd5, 0x16fb, 0x1780, 0, 0]),
        ("short_b17", "b53ecd71", 17, 4, [0x16a7d, 0x135c4, 0, 0]),
        ("short_b18", "abcd", 18, 3, [0x2af34, 0, 0]),
        ("short_b19", "b53ecd", 19, 5, [0x5a9f6, 0x34000, 0, 0, 0]),
        ("short_b20", "ff", 20, 3, [0xff000, 0, 0]),
        ("short_b21", "deadbeef", 21, 4, [0x1bd5b7, 0x1bbc00, 0, 0]),
        ("short_b23", "b53ecd71a8", 23, 4, [0x5a9f66, 0x5c6a00, 0, 0]),
        ("all_ones_b23", "ffffffffffffffff", 23, 4, [0x7fffff, 0x7fffff, 0x7fffe0, 0]),
        ("exact_b18", "b53ecd71a846e29f5c", 18, 4, [0x2d4fb, 0xd71a, 0x211b8, 0x29f5c]),
        ("exact_b22", "b53ecd71a846e29f5c0df3", 22, 4, [0x2d4fb3, 0x171a84, 0x1b8a7d, 0x1c0df3]),
        ("exact_b20", "b53ecd71a846e29f5c0d", 20, 4, [0xb53ec, 0xd71a8, 0x46e29, 0xf5c0d]),
        ("long_b17", "b53ecd71a846e29f5c0d", 17, 3, [0x16a7d, 0x135c6, 0x14237]),
        ("long_b21", "b53ecd71a846e29f5c0df360", 21, 4, [0x16a7d9, 0x15c6a1, 0x3714f, 0x15c0df]),
        ("long_b23", "b53ecd71a846e29f5c0df360", 23, 3, [0x5a9f66, 0x5c6a11, 0x5c53eb]),
        ("long_b13", "b53ecd71a846e29f5c0d", 13, 6, [0x16a7, 0x1b35, 0x18d4, 0x46e, 0x53e, 0x1703]),
        ("all_ones_b5", "ffffffff", 5, 6, [0x1f] * 6),
        ("long_b5", "b53ecd71a846e29f", 5, 6, [0x16, 0x14, 0x1f, 0xc, 0x1a, 0x1c]),
    ]:
        x = bytes.fromhex(xhex)
        got = s.base_2b(x, b, out_len)
        assert got == want, (label, got, want)
        cases.append({"name": f"base_2b/table/{label}", "kind": "base_2b", "x": xhex,
                      "b": b, "out_len": out_len, "expected": got})

    # ADRS serialization for every address type.
    h, idx = 0xA5, 0x0102030405060708
    adrs = [
        ("WotsTwHash", s.WotsTwHash(h, idx, 0x11121314, 0x21222324, 0x31323334)),
        ("WotsTwPrf", s.WotsTwPrf(h, idx, 0x11121314, 0x21222324)),
        ("WotsTwPk", s.WotsTwPk(h, idx, 0x11121314)),
        ("XmssTree", s.XmssTree(h, idx, 0x21222324, 0x31323334)),
        ("ForsTree", s.ForsTree(h, idx, 0x11121314, 0x21222324, 0x31323334)),
        ("ForsRoots", s.ForsRoots(h, idx, 0x11121314)),
        ("ForsPrf", s.ForsPrf(h, idx, 0x11121314, 0x31323334)),
        ("WotsCHash", s.WotsCHash(h, idx, 0x21222324, 0x31323334)),
        ("WotsCPrf", s.WotsCPrf(h, idx, 0x01, 0xFE, 0x21222324)),
        ("WotsCPk", s.WotsCPk(h, idx)),
        ("WotsCGrind", s.WotsCGrind(h, idx)),
        ("FxmssTree", s.FxmssTree(h, idx)),
    ]
    for name, a in adrs:
        fields = {k: v for k, v in vars(a).items()}
        cases.append({"name": f"adrs/{name}", "kind": "adrs", "type": name,
                      "fields": fields, "expected": hx(a.serialize())})

    # Tweakable hash functions.
    m1 = det("hash/m1", 16)
    m2 = det("hash/m2", 32)
    cases.append({"name": "F/wots_tw", "kind": "F", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.WotsTwHash(3, 77, 5, 9, 2).serialize()),
                  "m": hx(m1), "expected": hx(s.F(pk_seed, s.WotsTwHash(3, 77, 5, 9, 2), m1))})
    cases.append({"name": "F/fors", "kind": "F", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.ForsTree(0, 2**36 - 1, 511, 0, 81919).serialize()),
                  "m": hx(m1), "expected": hx(s.F(pk_seed, s.ForsTree(0, 2**36 - 1, 511, 0, 81919), m1))})
    cases.append({"name": "H/fxmss", "kind": "H", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.FxmssTree(254, 1).serialize()),
                  "m": hx(m2), "expected": hx(s.H(pk_seed, s.FxmssTree(254, 1), m2))})
    cases.append({"name": "H/xmss", "kind": "H", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.XmssTree(4, 0, 9, 0).serialize()),
                  "m": hx(m2), "expected": hx(s.H(pk_seed, s.XmssTree(4, 0, 9, 0), m2))})
    ml = det("hash/ml_tw", s.WOTS_TW_CHAINS_SIZE)
    cases.append({"name": "T_sl", "kind": "T_sl", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.WotsTwPk(1, 2, 3).serialize()), "m": hx(ml),
                  "expected": hx(s.T_sl(pk_seed, s.WotsTwPk(1, 2, 3), ml))})
    ml = det("hash/ml_c", s.WOTS_C_CHAINS_SIZE)
    cases.append({"name": "T_sf", "kind": "T_sf", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.WotsCPk(250, 1).serialize()), "m": hx(ml),
                  "expected": hx(s.T_sf(pk_seed, s.WotsCPk(250, 1), ml))})
    mk = det("hash/mk", s.SPHX_FORS_COUNT * 16)
    cases.append({"name": "T_k", "kind": "T_k", "pk_seed": hx(pk_seed),
                  "adrs": hx(s.ForsRoots(0, 12345, 77).serialize()), "m": hx(mk),
                  "expected": hx(s.T_k(pk_seed, s.ForsRoots(0, 12345, 77), mk))})
    dg = det("hash/grind_digest", 32)
    for ctr in (0, 1, 0xFFFF):
        a = s.WotsCGrind(250, 1)
        cases.append({"name": f"H_grind/{ctr}", "kind": "H_grind", "pk_seed": hx(pk_seed),
                      "adrs": hx(a.serialize()), "digest": hx(dg), "counter": ctr,
                      "expected": hx(s.H_grind(pk_seed, a, dg, ctr))})
    for name, a in [("wots_tw", s.WotsTwPrf(4, 0, 17, 34)),
                    ("wots_c", s.WotsCPrf(255 - 8, 200, 1, 8, 31)),
                    ("fors", s.ForsPrf(0, 99, 3, 4095))]:
        cases.append({"name": f"PRF/{name}", "kind": "PRF", "pk_seed": hx(pk_seed),
                      "sk_seed": hx(sk_seed), "adrs": hx(a.serialize()),
                      "expected": hx(s.PRF(pk_seed, sk_seed, a))})

    # HMAC and message PRFs / digests.
    for i, (klen, mlen) in enumerate([(0, 0), (16, 3), (64, 100), (33, 200)]):
        k = det(f"hash/hmac_key/{i}", klen)
        m = det(f"hash/hmac_msg/{i}", mlen)
        cases.append({"name": f"hmac_sha256/{i}", "kind": "hmac_sha256", "key": hx(k),
                      "message": hx(m), "expected": hx(s.hmac_sha256(k, m))})
    opt = det("hash/opt_rand", 16)
    for i, mlen in enumerate([0, 32, 300]):
        m = det(f"hash/msg/{i}", mlen)
        cases.append({"name": f"PRF_msg_sl/{i}", "kind": "PRF_msg_sl", "sk_prf": hx(sk_prf),
                      "opt_rand": hx(opt), "message": hx(m),
                      "expected": hx(s.PRF_msg_sl(sk_prf, opt, m))})
        for lh, li in [(254, 1), (0, 2**64 - 1)]:
            cases.append({"name": f"PRF_msg_sf/{i}/{lh}", "kind": "PRF_msg_sf",
                          "sk_prf": hx(sk_prf), "pk_seed": hx(pk_seed),
                          "leaf_height": lh, "leaf_index": li, "message": hx(m),
                          "expected": hx(s.PRF_msg_sf(sk_prf, pk_seed, lh, li, m))})
        R = det(f"hash/R/{i}", 16)
        root = det(f"hash/root/{i}", 16)
        cases.append({"name": f"H_msg_sl/{i}", "kind": "H_msg_sl", "R": hx(R),
                      "pk_seed": hx(pk_seed), "root": hx(root), "message": hx(m),
                      "expected": hx(s.H_msg_sl(R, pk_seed, root, m))})
        for lh, li in [(250, 3), (191, 2**64 - 2)]:
            cases.append({"name": f"H_msg_sf/{i}/{lh}", "kind": "H_msg_sf", "R": hx(R),
                          "pk_seed": hx(pk_seed), "root": hx(root),
                          "leaf_height": lh, "leaf_index": li, "message": hx(m),
                          "expected": hx(s.H_msg_sf(R, pk_seed, root, lh, li, m))})
    return cases


# ---------------------------------------------------------------------------
# wotstw.json / wotsc.json
# ---------------------------------------------------------------------------

BIP_EXAMPLE_INDEXES = [10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13,
                       10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13]


def gen_wotstw():
    cases = []
    # The worked example from the BIP section "wots_tw_message_to_indexes".
    msg = bytes((BIP_EXAMPLE_INDEXES[2 * i] << 4) | BIP_EXAMPLE_INDEXES[2 * i + 1]
                for i in range(16))
    got = s.wots_tw_message_to_indexes(msg)
    assert got[:32] == BIP_EXAMPLE_INDEXES
    assert s.WOTS_TW_CHECKSUM_MAX - sum(BIP_EXAMPLE_INDEXES) == 260
    assert got[32:] == [1, 0, 4]
    assert got == s.wots_tw_message_to_indexes_alt(msg)
    cases.append({"name": "message_to_indexes/bip_example", "kind": "message_to_indexes",
                  "message": hx(msg), "expected": got})
    for i, m in enumerate([bytes(16), b"\xff" * 16, det("wotstw/m2i", 16)]):
        cases.append({"name": f"message_to_indexes/{i}", "kind": "message_to_indexes",
                      "message": hx(m), "expected": s.wots_tw_message_to_indexes(m)})

    pk_seed = det("wotstw/pk_seed", 16)
    sk_seed = det("wotstw/sk_seed", 16)
    for i, (layer, tree, kp) in enumerate([(0, 0, 0), (4, 0, 511), (2, 2**27 - 1, 300)]):
        node = det(f"wotstw/chain/{i}", 16)
        cases.append({"name": f"chain_iter/{i}", "kind": "chain_iter", "node": hx(node),
                      "start": 3, "stop": 15, "pk_seed": hx(pk_seed), "layer": layer,
                      "tree_address": tree, "keypair_index": kp, "chain_index": 34,
                      "expected": hx(s.wots_tw_chain_iter(node, 3, 15, pk_seed, layer, tree, kp, 34))})
        m = det(f"wotstw/msg/{i}", 16)
        pk = s.wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree, kp)
        sig = s.wots_tw_sign(m, sk_seed, pk_seed, layer, tree, kp)
        assert s.wots_tw_pubkey_from_sig(sig, m, pk_seed, layer, tree, kp) == pk
        cases.append({"name": f"sign/{i}", "kind": "sign", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "layer": layer, "tree_address": tree,
                      "keypair_index": kp, "message": hx(m), "pubkey": hx(pk),
                      "signature": hx(sig)})
    return cases


def gen_wotsc():
    cases = []
    pk_seed = det("wotsc/pk_seed", 16)
    sk_seed = det("wotsc/sk_seed", 16)
    dg = det("wotsc/digest/map", 32)
    for ctr in range(6):
        r = s.wots_c_map_digest(pk_seed, dg, 250, 1, ctr)
        cases.append({"name": f"map_digest/{ctr}", "kind": "map_digest", "pk_seed": hx(pk_seed),
                      "digest": hx(dg), "node_height": 250, "node_index": 1, "counter": ctr,
                      "expected": r})
    for i, (nh, ni, shape, depth) in enumerate([
        (254, 1, 0, 5), (250, 0, 0, 5), (255 - 8, 200, 1, 8), (191, 2**64 - 1, 1, 64), (0, 1, 0, 255),
    ]):
        d = det(f"wotsc/digest/{i}", 32)
        ctr, idxs = s.wots_c_grind_to_constant_sum(pk_seed, d, nh, ni)
        pk = s.wots_c_pubkey_gen(sk_seed, pk_seed, nh, ni, shape, depth)
        sig = s.wots_c_sign(d, sk_seed, pk_seed, nh, ni, shape, depth)
        assert s.wots_c_pubkey_from_sig(sig, d, pk_seed, nh, ni) == pk
        cases.append({"name": f"sign/{i}", "kind": "sign", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "node_height": nh, "node_index": ni,
                      "tree_shape": shape, "tree_depth": depth, "digest": hx(d),
                      "counter": ctr, "indexes": idxs, "pubkey": hx(pk), "signature": hx(sig)})
        # A counter that does not yield the constant sum must be rejected.
        bad = None
        for c in range(2**16):
            if s.wots_c_map_digest(pk_seed, d, nh, ni, c) is None:
                bad = c
                break
        badsig = s.to_bytes(bad, 2) + sig[2:]
        cases.append({"name": f"pubkey_from_sig/bad_counter/{i}", "kind": "pubkey_from_sig",
                      "pk_seed": hx(pk_seed), "node_height": nh, "node_index": ni,
                      "digest": hx(d), "signature": hx(badsig),
                      "expected": None if s.wots_c_pubkey_from_sig(badsig, d, pk_seed, nh, ni) is None
                      else hx(s.wots_c_pubkey_from_sig(badsig, d, pk_seed, nh, ni))})
    return cases


# ---------------------------------------------------------------------------
# xmss.json / fxmss.json / fors.json / slhdsa.json
# ---------------------------------------------------------------------------

def gen_xmss():
    cases = []
    pk_seed = det("xmss/pk_seed", 16)
    sk_seed = det("xmss/sk_seed", 16)
    for i, (idx, ht, layer, tree) in enumerate([(0, 0, 0, 0), (5, 1, 1, 9), (3, 3, 4, 0), (0, 9, 4, 0)]):
        cases.append({"name": f"node/{i}", "kind": "node", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "node_index": idx, "node_height": ht,
                      "layer": layer, "tree_address": tree,
                      "expected": hx(s.xmss_node(sk_seed, idx, ht, pk_seed, layer, tree))})
    root = s.xmss_node(sk_seed, 0, s.SPHX_XMSS_HEIGHT, pk_seed, 3, 5)
    for i, kp in enumerate([0, 257, 511]):
        m = det(f"xmss/msg/{i}", 16)
        sig = s.xmss_sign(m, sk_seed, kp, pk_seed, 3, 5)
        assert s.xmss_pubkey_from_sig(kp, sig, m, pk_seed, 3, 5) == root
        cases.append({"name": f"sign/{i}", "kind": "sign", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "keypair_index": kp, "layer": 3,
                      "tree_address": 5, "message": hx(m), "signature": hx(sig),
                      "root": hx(root)})
    return cases


def gen_fxmss():
    cases = []
    pk_seed = det("fxmss/pk_seed", 16)
    sk_seed = det("fxmss/sk_seed", 16)
    for shape, depth in [(0, 1), (0, 3), (0, 9), (1, 1), (1, 4)]:
        root = s.fxmss_node(sk_seed, 0, s.FXMSS_HEIGHT, pk_seed, shape, depth)
        cases.append({"name": f"root/{shape}/{depth}", "kind": "root", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "tree_shape": shape, "tree_depth": depth,
                      "expected": hx(root)})
        leaves = []
        ctr = 0
        while True:
            pos = s.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
            if pos is None:
                break
            leaves.append(pos)
            ctr += 1
        for li, lh in leaves:
            d = det(f"fxmss/digest/{shape}/{depth}/{li}/{lh}", 32)
            sig = s.fxmss_sign(d, sk_seed, li, lh, pk_seed, shape, depth)
            assert s.fxmss_pubkey_from_sig(li, lh, sig, d, pk_seed) == root
            cases.append({"name": f"sign/{shape}/{depth}/{lh}/{li}", "kind": "sign",
                          "sk_seed": hx(sk_seed), "pk_seed": hx(pk_seed),
                          "tree_shape": shape, "tree_depth": depth, "leaf_index": li,
                          "leaf_height": lh, "digest": hx(d), "signature": hx(sig),
                          "root": hx(root)})
    # Individual nodes, including the deep-index corner of a depth-64 tree.
    for i, (idx, ht, shape, depth) in enumerate([
        (2**64 - 1, 255 - 64, 1, 64), (2**63 - 1, 255 - 63, 1, 64), (1, 0, 0, 255), (0, 1, 0, 255),
    ]):
        cases.append({"name": f"node/{i}", "kind": "node", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "node_index": idx, "node_height": ht,
                      "tree_shape": shape, "tree_depth": depth,
                      "expected": hx(s.fxmss_node(sk_seed, idx, ht, pk_seed, shape, depth))})
    return cases


def gen_fors():
    cases = []
    pk_seed = det("fors/pk_seed", 16)
    sk_seed = det("fors/sk_seed", 16)
    for i, (idx, ht) in enumerate([(0, 0), (81919, 0), (9, 13), (100, 4)]):
        cases.append({"name": f"node/{i}", "kind": "node", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "node_index": idx, "node_height": ht,
                      "layer": 0, "tree_address": 77, "keypair_index": 300,
                      "expected": hx(s.fors_node(sk_seed, idx, ht, pk_seed, 0, 77, 300))})
    cases.append({"name": "sk_gen/0", "kind": "sk_gen", "sk_seed": hx(sk_seed),
                  "pk_seed": hx(pk_seed), "layer": 0, "tree_address": 77,
                  "keypair_index": 300, "node_index": 4097,
                  "expected": hx(s.fors_sk_gen(sk_seed, pk_seed, 0, 77, 300, 4097))})
    for i in range(2):
        d = det(f"fors/digest/{i}", s.FORS_DIGEST_SIZE)
        sig = s.fors_sign(d, sk_seed, pk_seed, 0, 2**36 - 1 - i, 511 - i)
        pk = s.fors_pubkey_from_sig(sig, d, pk_seed, 0, 2**36 - 1 - i, 511 - i)
        cases.append({"name": f"sign/{i}", "kind": "sign", "sk_seed": hx(sk_seed),
                      "pk_seed": hx(pk_seed), "layer": 0, "tree_address": 2**36 - 1 - i,
                      "keypair_index": 511 - i, "digest": hx(d), "signature": hx(sig),
                      "pubkey": hx(pk)})
    return cases


def gen_slhdsa():
    cases = []
    pk_seed = det("slhdsa/pk_seed", 16)
    for i in range(3):
        R = det(f"slhdsa/R/{i}", 16)
        root = det(f"slhdsa/root/{i}", 16)
        m = det(f"slhdsa/msg/{i}", 40 * i)
        fd, ti, li = s.slh_dsa_digest_message(R, pk_seed, root, m)
        cases.append({"name": f"digest_message/{i}", "kind": "digest_message", "R": hx(R),
                      "pk_seed": hx(pk_seed), "root": hx(root), "message": hx(m),
                      "fors_digest": hx(fd), "tree_index": ti, "leaf_index": li})
    seed = det("slhdsa/seed", 48)
    sk_seed, sk_prf, pk_seed = seed[:16], seed[16:32], seed[32:]
    sl_root = s.xmss_node(sk_seed, 0, s.SPHX_XMSS_HEIGHT, pk_seed, s.SPHX_LAYER_COUNT - 1, 0)
    for i, (mlen, ctx, opt) in enumerate([(32, b"", None), (0, b"ctx", det("slhdsa/opt", 16))]):
        m = det(f"slhdsa/sign_msg/{i}", mlen)
        sig = s.slh_dsa_sign(m, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt)
        assert s.slh_dsa_verify(m, sig, ctx, pk_seed, sl_root)
        cases.append({"name": f"sign/{i}", "kind": "sign", "sk_seed": hx(sk_seed),
                      "sk_prf": hx(sk_prf), "pk_seed": hx(pk_seed), "sl_root": hx(sl_root),
                      "message": hx(m), "ctx": hx(ctx),
                      "opt_rand": None if opt is None else hx(opt), "signature": hx(sig)})
    return cases


# ---------------------------------------------------------------------------
# shrincs.json
# ---------------------------------------------------------------------------

def gen_shrincs():
    cases = []

    # Key generation, including rejected structures.
    keys = {}
    for shape, depth in [(0, 1), (0, 5), (0, 31), (0, 255), (1, 1), (1, 3), (1, 8)]:
        seed = det(f"shrincs/seed/{shape}/{depth}", 48)
        sk, pk = s.shrincs_keygen(seed, bytes([shape, depth]))
        assert s.shrincs_pubkey_from_seckey(sk) == pk
        keys[(shape, depth)] = (seed, sk, pk)
        cases.append({"name": f"keygen/{shape}/{depth}", "kind": "keygen", "seed": hx(seed),
                      "sf_structure": hx(bytes([shape, depth])), "seckey": hx(sk),
                      "pubkey": hx(pk), "error": None})
    # One seed under four structures. The stateless half of the key
    # (pk_seed, sl_root) is shared; the stateful root differs, including
    # between UXMSS and BXMSS of depth 1, whose leaves sit at the same
    # positions and differ only by the tree shape in the WOTS+C PRF address.
    shared_seed = det("shrincs/seed/shared", 48)
    for shape, depth in [(0, 1), (1, 1), (0, 3), (1, 3)]:
        sk, pk = s.shrincs_keygen(shared_seed, bytes([shape, depth]))
        keys[("shared", shape, depth)] = (shared_seed, sk, pk)
        cases.append({"name": f"keygen/shared_seed/{shape}/{depth}", "kind": "keygen",
                      "seed": hx(shared_seed), "sf_structure": hx(bytes([shape, depth])),
                      "seckey": hx(sk), "pubkey": hx(pk), "error": None})
    shared_pks = [keys[("shared", sh, d)][2] for sh, d in [(0, 1), (1, 1), (0, 3), (1, 3)]]
    assert len({pk[:32] for pk in shared_pks}) == 1
    assert len({pk[32:] for pk in shared_pks}) == len(shared_pks)

    for shape, depth in [(2, 5), (255, 1), (0, 0), (1, 0), (1, 65), (1, 255)]:
        seed = det("shrincs/seed/invalid", 48)
        r = s.shrincs_keygen(seed, bytes([shape, depth]))
        assert isinstance(r, s.Err)
        cases.append({"name": f"keygen/invalid/{shape}/{depth}", "kind": "keygen",
                      "seed": hx(seed), "sf_structure": hx(bytes([shape, depth])),
                      "seckey": None, "pubkey": None, "error": type(r.error).__name__})

    # Leaf selection.
    for shape, depth, ctr in [
        (0, 1, 0), (0, 1, 1), (0, 1, 2), (0, 5, 0), (0, 5, 4), (0, 5, 5), (0, 5, 6),
        (0, 255, 254), (0, 255, 255), (0, 255, 256), (0, 255, None),
        (1, 1, 0), (1, 1, 1), (1, 1, 2), (1, 8, 255), (1, 8, 256),
        (1, 63, 2**63 - 1), (1, 63, 2**63), (1, 64, 0), (1, 64, 2**64 - 1), (1, 64, None),
    ]:
        r = s.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
        cases.append({"name": f"leaf_select/{shape}/{depth}/{ctr}", "kind": "leaf_select",
                      "sf_structure": hx(bytes([shape, depth])), "state_ctr": ctr,
                      "leaf_index": None if r is None else r[0],
                      "leaf_height": None if r is None else r[1]})

    def sign_case(name, key, msg, ctx, ctr, opt):
        seed, sk, pk = keys[key]
        sig = s.shrincs_sign(msg, ctx, sk, ctr, opt)
        if isinstance(sig, s.Err):
            cases.append({"name": name, "kind": "sign", "seckey": hx(sk), "pubkey": hx(pk),
                          "message": hx(msg), "ctx": hx(ctx), "state_ctr": ctr,
                          "opt_rand": None if opt is None else hx(opt), "signature": None,
                          "error": type(sig.error).__name__})
            return None
        assert s.shrincs_verify(msg, sig, ctx, pk)
        cases.append({"name": name, "kind": "sign", "seckey": hx(sk), "pubkey": hx(pk),
                      "message": hx(msg), "ctx": hx(ctx), "state_ctr": ctr,
                      "opt_rand": None if opt is None else hx(opt), "signature": hx(sig),
                      "error": None})
        return sig

    msg32 = det("shrincs/msg32", 32)
    ctx_tx = b"bitcoin-tx"
    sigs = {}

    # Every stateful slot of a depth-5 UXMSS key, then the stateless fallback.
    for ctr in range(6):
        sigs[("u5", ctr)] = sign_case(f"sign/uxmss5/ctr{ctr}", (0, 5), msg32, b"", ctr, None)
    sigs[("u5", "sl")] = sign_case("sign/uxmss5/exhausted", (0, 5), msg32, b"", 6, None)
    # Varied messages and contexts on the stateful path.
    sign_case("sign/uxmss1/empty_msg", (0, 1), b"", b"", 0, None)
    sign_case("sign/uxmss1/ctx", (0, 1), det("shrincs/msg_long", 1000), ctx_tx, 1, None)
    sign_case("sign/uxmss1/ctx255", (0, 1), msg32, det("shrincs/ctx255", 255), 0, None)
    sign_case("sign/uxmss1/ctx256", (0, 1), msg32, det("shrincs/ctx256", 256), 0, None)
    sign_case("sign/uxmss1/opt_rand_ignored", (0, 1), msg32, b"", 0, det("shrincs/opt", 16))
    # Deep unbalanced leaves: the largest stateful signatures (8-byte index).
    sigs[("u255", 254)] = sign_case("sign/uxmss255/ctr254", (0, 255), msg32, ctx_tx, 254, None)
    sign_case("sign/uxmss255/ctr255", (0, 255), msg32, ctx_tx, 255, None)
    sign_case("sign/uxmss255/ctr0", (0, 255), msg32, ctx_tx, 0, None)
    sign_case("sign/uxmss31/ctr7", (0, 31), msg32, b"", 7, None)
    # Balanced trees.
    for ctr in range(2):
        sign_case(f"sign/bxmss1/ctr{ctr}", (1, 1), msg32, b"", ctr, None)
    for ctr in (0, 5, 7):
        sigs[("b3", ctr)] = sign_case(f"sign/bxmss3/ctr{ctr}", (1, 3), msg32, ctx_tx, ctr, None)
    sign_case("sign/bxmss8/ctr200", (1, 8), msg32, b"", 200, None)
    # Stateless signatures: deterministic, hedged, with a context.
    sigs[("b3", "sl")] = sign_case("sign/bxmss3/stateless_det", (1, 3), msg32, b"", None, None)
    sign_case("sign/bxmss3/stateless_hedged", (1, 3), msg32, ctx_tx, None, det("shrincs/opt_sl", 16))
    # Deep UXMSS leaves on both sides of the 64-bit index boundary
    # (FXMSS_INDEX_BITS): the leaf index grows to 8 bytes and stops growing.
    for ctr in (63, 64, 127, 128):
        sign_case(f"sign/uxmss255/ctr{ctr}", (0, 255), msg32, b"", ctr, None)
    # A 1 KiB message on the stateless path.
    msg_1k = det("shrincs/msg_1k", 1024)
    sigs[("b3", "sl_1k")] = sign_case("sign/bxmss3/stateless_1k_msg", (1, 3), msg_1k, b"", None, None)
    sigs[("u5", "sf_1k")] = sign_case("sign/uxmss5/ctr3_1k_msg", (0, 5), msg_1k, b"", 3, None)

    # A secret key whose embedded FXMSS structure is invalid is refused on
    # both paths, before any signing.
    _, sk_u5, pk_u5_ = keys[(0, 5)]
    for shape, depth in [(2, 3), (255, 3), (1, 65), (0, 0), (1, 0)]:
        bad_sk = sk_u5[:64] + bytes([shape, depth]) + sk_u5[66:]
        for path, ctr in (("sf", 0), ("sl", None)):
            r = s.shrincs_sign(msg32, b"", bad_sk, ctr, None)
            assert isinstance(r, s.Err) and type(r.error).__name__ == "InvalidFxmssStructure"
            cases.append({"name": f"sign/invalid_sk_structure/{shape}/{depth}/{path}", "kind": "sign",
                          "seckey": hx(bad_sk), "pubkey": hx(pk_u5_), "message": hx(msg32),
                          "ctx": "", "state_ctr": ctr, "opt_rand": None, "signature": None,
                          "error": "InvalidFxmssStructure"})

    # Verification, positive and negative. Every expected result is the
    # reference implementation's own answer.
    def verify_case(name, msg, sig, ctx, pk):
        cases.append({"name": name, "kind": "verify", "message": hx(msg), "signature": hx(sig),
                      "ctx": hx(ctx), "pubkey": hx(pk),
                      "expected": s.shrincs_verify(msg, sig, ctx, pk)})

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 0x01
        return bytes(b)

    _, _, pk_u5 = keys[(0, 5)]
    sf = sigs[("u5", 2)]
    verify_case("verify/sf/valid", msg32, sf, b"", pk_u5)
    verify_case("verify/sf/wrong_msg", flip(msg32, 0), sf, b"", pk_u5)
    verify_case("verify/sf/wrong_ctx", msg32, sf, b"x", pk_u5)
    verify_case("verify/sf/ctx256", msg32, sf, det("shrincs/ctx256", 256), pk_u5)
    verify_case("verify/sf/flip_R", msg32, flip(sf, 1), b"", pk_u5)
    verify_case("verify/sf/flip_index", msg32, flip(sf, 17), b"", pk_u5)
    verify_case("verify/sf/flip_counter", msg32, flip(sf, 19), b"", pk_u5)
    verify_case("verify/sf/flip_chain", msg32, flip(sf, 100), b"", pk_u5)
    verify_case("verify/sf/flip_auth", msg32, flip(sf, len(sf) - 1), b"", pk_u5)
    verify_case("verify/sf/truncated", msg32, sf[:-1], b"", pk_u5)
    verify_case("verify/sf/extended", msg32, sf + b"\x00", b"", pk_u5)
    verify_case("verify/sf/indicator_minus1", msg32, bytes([sf[0] - 1]) + sf[1:], b"", pk_u5)
    verify_case("verify/sf/indicator_plus1", msg32, bytes([sf[0] + 1]) + sf[1:], b"", pk_u5)
    # Leaf index that does not fit the leaf depth (leaf at depth 3: index 8).
    s0 = sigs[("u5", 2)]
    oob = s0[:17] + bytes([8]) + s0[18:]
    verify_case("verify/sf/index_out_of_range", msg32, oob, b"", pk_u5)
    verify_case("verify/sf/wrong_pubkey_sf_root", msg32, sf, b"", pk_u5[:32] + bytes(16))
    verify_case("verify/sf/wrong_pubkey_sl_root", msg32, sf, b"", pk_u5[:16] + bytes(16) + pk_u5[32:])
    verify_case("verify/sf/pubkey47", msg32, sf, b"", pk_u5[:47])
    verify_case("verify/sf/pubkey49", msg32, sf, b"", pk_u5 + b"\x00")
    verify_case("verify/empty_signature", msg32, b"", b"", pk_u5)
    verify_case("verify/indicator_only", msg32, bytes([255]), b"", pk_u5)
    verify_case("verify/sf/min_len_minus1", msg32, sf[:s.SHRINCS_SF_SIGNATURE_SIZE_MIN - 1], b"", pk_u5)
    # Every other stateful slot of the depth-5 key verifies.
    for ctr in (0, 1, 3, 4, 5):
        verify_case(f"verify/sf/uxmss5/ctr{ctr}", msg32, sigs[("u5", ctr)], b"", pk_u5)
    # Max-size stateful signature.
    _, _, pk_u255 = keys[(0, 255)]
    big = sigs[("u255", 254)]
    assert len(big) == s.SHRINCS_SF_SIGNATURE_SIZE_MAX
    verify_case("verify/sf/max_size", msg32, big, ctx_tx, pk_u255)
    verify_case("verify/sf/max_size_wrong_ctx", msg32, big, b"", pk_u255)
    verify_case("verify/sf/max_size_flip_index_msb", msg32, flip(big, 17), ctx_tx, pk_u255)
    # Stateless.
    _, _, pk_b3 = keys[(1, 3)]
    sl = sigs[("b3", "sl")]
    assert len(sl) == s.SHRINCS_SL_SIGNATURE_SIZE
    verify_case("verify/sl/valid", msg32, sl, b"", pk_b3)
    verify_case("verify/sl/wrong_ctx", msg32, sl, ctx_tx, pk_b3)
    verify_case("verify/sl/wrong_msg", flip(msg32, 31), sl, b"", pk_b3)
    verify_case("verify/sl/flip_R", msg32, flip(sl, 1), b"", pk_b3)
    verify_case("verify/sl/flip_fors", msg32, flip(sl, 17 + 16 * 5), b"", pk_b3)
    verify_case("verify/sl/flip_ht", msg32, flip(sl, len(sl) - 1), b"", pk_b3)
    verify_case("verify/sl/truncated", msg32, sl[:-1], b"", pk_b3)
    verify_case("verify/sl/extended", msg32, sl + b"\x00", b"", pk_b3)
    verify_case("verify/sl/indicator_254", msg32, bytes([254]) + sl[1:], b"", pk_b3)
    verify_case("verify/sl/wrong_sf_root", msg32, sl, b"", pk_b3[:32] + bytes(16))
    verify_case("verify/sl/wrong_sl_root", msg32, sl, b"", pk_b3[:16] + bytes(16) + pk_b3[32:])
    verify_case("verify/sl/u5_exhausted_fallback", msg32, sigs[("u5", "sl")], b"", pk_u5)
    # A signature under one key must not verify under another.
    verify_case("verify/cross_key", msg32, sigs[("b3", 5)], ctx_tx, pk_u5)
    verify_case("verify/sf/bxmss3/ctr5", msg32, sigs[("b3", 5)], ctx_tx, pk_b3)

    def verify_expect(name, msg, sig, ctx, pk, want):
        assert s.shrincs_verify(msg, sig, ctx, pk) is want, name
        verify_case(name, msg, sig, ctx, pk)

    # 1 KiB messages: one flipped bit at either end is rejected.
    sl_1k, sf_1k = sigs[("b3", "sl_1k")], sigs[("u5", "sf_1k")]
    verify_expect("verify/sl/1k_msg", msg_1k, sl_1k, b"", pk_b3, True)
    verify_expect("verify/sl/1k_msg_flip_last", flip(msg_1k, 1023), sl_1k, b"", pk_b3, False)
    verify_expect("verify/sf/1k_msg_flip_first", flip(msg_1k, 0), sf_1k, b"", pk_u5, False)

    # Keys from one seed share pk_seed and sl_root. Each signature binds the
    # full public key, so neither path verifies under the sibling key.
    _, sk_su3, pk_su3 = keys[("shared", 0, 3)]
    _, sk_sb3, pk_sb3 = keys[("shared", 1, 3)]
    sl_su3 = s.shrincs_sign(msg32, b"", sk_su3, None, None)
    sf_su3 = s.shrincs_sign(msg32, b"", sk_su3, 0, None)
    verify_expect("verify/sl/shared_seed/own_key", msg32, sl_su3, b"", pk_su3, True)
    verify_expect("verify/sl/shared_seed/sibling_key", msg32, sl_su3, b"", pk_sb3, False)
    verify_expect("verify/sf/shared_seed/own_key", msg32, sf_su3, b"", pk_su3, True)
    verify_expect("verify/sf/shared_seed/sibling_key", msg32, sf_su3, b"", pk_sb3, False)

    # The verifier accepts any grinding counter whose digest mapping has the
    # constant sum, not only the lowest one an honest signer finds.
    lowest_grind = s.wots_c_grind_to_constant_sum

    def grind_second_lowest(pk_seed, digest, node_height, node_index):
        lowest = lowest_grind(pk_seed, digest, node_height, node_index)
        assert not isinstance(lowest, s.Err)
        for counter in range(lowest[0] + 1, 2**16):
            idx = s.wots_c_map_digest(pk_seed, digest, node_height, node_index, counter)
            if idx is not None:
                return counter, idx
        return s.Err(s.WotsCGrindExhausted())

    for name, key, ctx, ctr in (("uxmss5/ctr2", (0, 5), b"", 2), ("bxmss3/ctr5", (1, 3), ctx_tx, 5)):
        _, sk_k, pk_k = keys[key]
        with patched("wots_c_grind_to_constant_sum", grind_second_lowest):
            alt = s.shrincs_sign(msg32, ctx, sk_k, ctr, None)
        assert not isinstance(alt, s.Err) and alt != s.shrincs_sign(msg32, ctx, sk_k, ctr, None)
        verify_expect(f"verify/sf/{name}/non_minimal_counter", msg32, alt, ctx, pk_k, True)

    # A WOTS+C signature whose chains match the index set of its counter,
    # but whose index set does not have the constant sum. Only the verifier's
    # constant-sum check rejects it.
    def grind_wrong_sum(pk_seed, digest, node_height, node_index):
        for counter in range(2**16):
            hashed = s.H_grind(pk_seed, s.WotsCGrind(node_height, node_index), digest, counter)
            idx = s.base_2b(hashed, s.WOTS_C_CHAIN_BITS, s.WOTS_C_CHAIN_COUNT)
            if sum(idx) != s.WOTS_C_CONSTANT_SUM:
                return counter, idx
        return s.Err(s.WotsCGrindExhausted())

    for name, key, ctx, ctr in (("uxmss5/ctr2", (0, 5), b"", 2), ("uxmss255/ctr254", (0, 255), ctx_tx, 254)):
        _, sk_k, pk_k = keys[key]
        with patched("wots_c_grind_to_constant_sum", grind_wrong_sum):
            bad = s.shrincs_sign(msg32, ctx, sk_k, ctr, None)
        assert not isinstance(bad, s.Err)
        verify_expect(f"verify/sf/{name}/non_constant_sum", msg32, bad, ctx, pk_k, False)
    return cases


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else ROOT
    write(out_dir, "constants.json", "constants",
          "Parameters and derived constants of the SHRINCS BIP.", gen_constants())
    write(out_dir, "hash.json", "hash",
          "base_2b, ADRS serialization, tweakable hashes, PRFs, HMAC and message digests.",
          gen_hash())
    write(out_dir, "wotstw.json", "wotstw", "WOTS-TW one-time signatures (stateless path).",
          gen_wotstw())
    write(out_dir, "wotsc.json", "wotsc", "WOTS+C one-time signatures (stateful path).",
          gen_wotsc())
    write(out_dir, "xmss.json", "xmss", "XMSS trees of the SLH-DSA hypertree.", gen_xmss())
    write(out_dir, "fxmss.json", "fxmss", "Flexible XMSS (stateful path).", gen_fxmss())
    write(out_dir, "fors.json", "fors", "FORS few-time signatures.", gen_fors())
    write(out_dir, "slhdsa.json", "slhdsa", "SLH-DSA with the SHRINCS parameter set.",
          gen_slhdsa())
    write(out_dir, "shrincs.json", "shrincs",
          "SHRINCS key generation, leaf selection, signing and verification.", gen_shrincs())


if __name__ == "__main__":
    main()
