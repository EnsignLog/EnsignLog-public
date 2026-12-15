#!/usr/bin/env python3
"""Independent verifier for ENSL-EVIDENCE-v1 and -v2 packages (EnsignLog). It does not contact EnsignLog.
Requirements: Python 3.9+ and the "cryptography" package (pip install cryptography). Optional: the OpenTimestamps
client to check the Bitcoin anchor ("ots verify roots/<day>.root.ots").
Usage: python verify.py   (inside the unzipped package folder)

It reports each check separately, so you can see what has been proven and what still depends on EnsignLog."""
import hashlib, json, os, sys
from pathlib import Path

def H(b): return hashlib.sha256(b).digest()
def leaf(x): return H(b"\x00" + bytes.fromhex(x))
def node(l, r): return H(b"\x01" + l + r)

def verify_inclusion(index, size, lh, path, root):          # RFC 9162 2.1.3.2
    if index >= size:
        return False
    fn, sn, r = index, size - 1, lh
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1; sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def verify_consistency(first, second, h1, h2, path):        # RFC 9162 2.1.4.2
    if first < 1 or first > second:
        return False
    if first == second:
        return not path and h1 == h2
    if first & (first - 1) == 0:
        path = [h1] + list(path)
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node(c, fr); sr = node(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1; sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1; sn >>= 1
    return fr == h1 and sr == h2 and sn == 0

REQUIRED = [("CERTIFICATE.html", "CERTIFICADO.html"), ("certificate.json", "certificado.json"), ("package_manifest.json",),
            ("signature.ed25519",), ("ed25519.pub",), ("merkle_proof.json",), ("source_manifest.json",)]

def main():
    base = Path(__file__).resolve().parent
    verbose = "-v" in sys.argv
    res = {}
    def line(cond, msg):
        if verbose or not cond:
            print(("OK    " if cond else "FAIL  ") + msg)
        return cond
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    missing = [" / ".join(r) for r in REQUIRED if not any((base / x).exists() for x in r)]
    res["EVIDENCE_COMPLETENESS"] = "PASS" if not missing else "FAIL (missing: " + ", ".join(missing) + ")"
    pub = json.loads((base / "ed25519.pub").read_text(encoding="utf-8"))["public_key_hex"]
    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub))
    man_b = (base / "package_manifest.json").read_bytes()
    try:
        pk.verify(bytes.fromhex((base / "signature.ed25519").read_text().strip()), man_b); sig = True
    except Exception:
        sig = False
    res["SIGNATURE_VALIDITY"] = "PASS" if line(sig, "Ed25519 signature of the package manifest") else "FAIL"
    man = json.loads(man_b)
    integ = all([line((base / rel).exists() and hashlib.sha256((base / rel).read_bytes()).hexdigest() == sha, f"SHA-256 of {rel}")
                 for rel, sha in man["files"].items()])
    res["PACKAGE_INTEGRITY"] = "PASS" if integ else "FAIL"
    roots, rs = {}, []
    for rj in sorted((base / "roots").glob("*.json")):
        d = json.loads(rj.read_text(encoding="utf-8"))
        try:
            pk.verify(bytes.fromhex(d["signature_ed25519"]), d["signed_message"].encode()); s = True
        except Exception:
            s = False
        rs.append(line(s and d["signed_message"].endswith(d["root"]), f"signature of the root of day {d['day_utc']}"))
        roots[d["day_utc"]] = d["root"]
    res["ROOT_SIGNATURES"] = ("PASS" if all(rs) else "FAIL") + f" ({len(rs)} day(s))"
    proofs = json.loads((base / "merkle_proof.json").read_text(encoding="utf-8"))
    mk = []
    for pr in proofs:
        x = leaf(pr["sha256"])
        for side, sib in pr["path"]:
            x = node(bytes.fromhex(sib), x) if side == "L" else node(x, bytes.fromhex(sib))
        mk.append(line(x.hex() == roots.get(pr["day_utc"]), f"Merkle path of {pr['file']} to the root of {pr['day_utc']}"))
        f = base / pr["file"]
        if f.exists():
            mk.append(line(hashlib.sha256(f.read_bytes()).hexdigest() == pr["sha256"], f"file {pr['file']} is the sealed one"))
    sealed = {pr["file"] for pr in proofs}
    official = [rel for rel in man["files"] if rel.startswith("original_sources/") and "/historico/" not in rel
                and not rel.startswith("original_sources/historico/")]
    uncovered = [rel for rel in official if rel not in sealed]
    res["MERKLE_INCLUSION"] = ("PASS" if all(mk) else "FAIL") + f" ({len(proofs)} file(s))" + (
        f"; PARTIAL: {len(uncovered)} official file(s) of days not yet sealed" if uncovered else "")
    # EnsignLog 2: registro continuo de solo adición
    pqfp = None
    protocol = man.get("protocol", "ENSL-EVIDENCE-v1")
    log = base / "log"
    core_keys = ["EVIDENCE_COMPLETENESS", "SIGNATURE_VALIDITY", "PACKAGE_INTEGRITY", "ROOT_SIGNATURES", "MERKLE_INCLUSION"]
    if (log / "inclusion.json").exists():
        core_keys += ["LOG_CONSISTENCY", "LOG_INCLUSION"]
        heads = sorted((json.loads(p.read_text(encoding="utf-8")) for p in (log / "sth").glob("*.json")),
                       key=lambda d: d["tree_size"])
        hs = []
        for d in heads:
            good = d.get("public_key_hex") == pub and d["signed_message"] == (
                f"ENSIGNLOG-STH-V2|{d['tree_size']}|{d['root']}|{d['last_day']}|{d['timestamp']}")
            try:
                pk.verify(bytes.fromhex(d["signature_ed25519"]), d["signed_message"].encode())
            except Exception:
                good = False
            hs.append(line(good, f"signature of log head {d['tree_size']} (last day {d['last_day']})"))
        cs = []
        for x, y in zip(heads, heads[1:]):
            cf = log / "consistency" / f"{x['tree_size']:06d}-{y['tree_size']:06d}.json"
            ok_c = False
            if cf.exists():
                c = json.loads(cf.read_text(encoding="utf-8"))
                ok_c = verify_consistency(x["tree_size"], y["tree_size"], bytes.fromhex(x["root"]), bytes.fromhex(y["root"]),
                                          [bytes.fromhex(h) for h in c["path"]])
            cs.append(line(ok_c, f"log head {x['tree_size']} is contained, unchanged, in log head {y['tree_size']}"))
        res["LOG_CONSISTENCY"] = ("PASS" if heads and all(hs) and all(cs) else "FAIL") + \
            f" ({len(heads)} signed head(s), {len(cs)} consistency proof(s))"
        inc = json.loads((log / "inclusion.json").read_text(encoding="utf-8"))
        last = heads[-1] if heads else None
        il = []
        for e in inc["days"]:
            rj = base / "roots" / f"{e['day']}.json"
            ok_i = False
            if last and rj.exists() and e["tree_size"] == last["tree_size"]:
                rd = json.loads(rj.read_text(encoding="utf-8"))
                lh = H(b"\x00" + f"ENSL-DAY-V1|{e['day']}|{rd['root']}|{rd['n_leaves']}".encode())
                ok_i = verify_inclusion(e["index"], e["tree_size"], lh, [bytes.fromhex(h) for h in e["path"]],
                                        bytes.fromhex(last["root"]))
            il.append(line(ok_i, f"day {e['day']} is in the signed log head {e['tree_size']}"))
        pend = inc.get("not_yet_in_log", [])
        res["LOG_INCLUSION"] = ("PASS" if all(il) else "FAIL") + f" ({len(il)} day(s))" + (
            f"; PARTIAL: {len(pend)} day(s) not yet in the log" if pend else "")
        # EnsignLog 2.2: firmas poscuánticas de las cabezas
        kj = log / "keys" / "keys.json"
        if kj.exists():
            import shutil, subprocess, tempfile
            kd = json.loads(kj.read_text(encoding="utf-8"))
            pqmap = {"ML-DSA-65": ("mldsa65", "signature_ml_dsa_65"), "SLH-DSA-SHA2-192s": ("slhdsa192s", "signature_slh_dsa_sha2_192s")}
            ob = None
            for cand in (os.environ.get("ENSIGNLOG_OPENSSL"), "/opt/openssl-3.5/bin/openssl", shutil.which("openssl")):
                if cand and os.path.exists(cand):
                    try:
                        lst = subprocess.run([cand, "list", "-signature-algorithms"], capture_output=True, text=True, timeout=30).stdout
                    except Exception:
                        continue
                    if "ML-DSA-65" in lst and "SLH-DSA-SHA2-192s" in lst:
                        ob = cand; break
            fps_ok = True
            for alg, (stem, _) in pqmap.items():
                pem = log / "keys" / f"{stem}.pub.pem"
                if ob and pem.exists():
                    der = subprocess.run([ob, "pkey", "-pubin", "-in", str(pem), "-outform", "DER"], capture_output=True).stdout
                    fps_ok = fps_ok and hashlib.sha256(der).hexdigest() == kd["keys"][alg]["fingerprint_sha256"]
            required = [d for d in heads if d["tree_size"] > kd["pq_required_after_tree_size"]]
            missing = [d["tree_size"] for d in required if not all(f in d for _, f in pqmap.values())]
            pql = []
            if ob:
                with tempfile.TemporaryDirectory() as td:
                    for d in required:
                        for alg, (stem, field) in pqmap.items():
                            if field not in d:
                                continue
                            m = os.path.join(td, "m"); sg = os.path.join(td, "s")
                            open(m, "wb").write(d["signed_message"].encode()); open(sg, "wb").write(bytes.fromhex(d[field]))
                            r = subprocess.run([ob, "pkeyutl", "-verify", "-pubin", "-inkey", str(log / "keys" / f"{stem}.pub.pem"),
                                                "-rawin", "-in", m, "-sigfile", sg], capture_output=True)
                            pql.append(line(r.returncode == 0 and d.get("pq_public_keys", {}).get(alg) == kd["keys"][alg]["fingerprint_sha256"],
                                            f"{alg} signature of log head {d['tree_size']}"))
                core_keys += ["PQ_SIGNATURES"]
                res["PQ_SIGNATURES"] = ("PASS" if all(pql) and fps_ok and not missing else "FAIL") + \
                    f" ({len(required)} head(s) x ML-DSA-65 + SLH-DSA-SHA2-192s" + (f"; missing on heads {missing}" if missing else "") + ")"
            elif missing:
                core_keys += ["PQ_SIGNATURES"]
                res["PQ_SIGNATURES"] = f"FAIL (post-quantum signatures missing on heads {missing})"
            else:
                res["PQ_SIGNATURES"] = (f"NOT CHECKED HERE ({len(required)} head(s) carry ML-DSA-65 + SLH-DSA-SHA2-192s; "
                                        "needs OpenSSL >= 3.5: set ENSIGNLOG_OPENSSL to its openssl binary)")
            pqfp = "; ".join(f"{a} {kd['keys'][a]['fingerprint_sha256'][:16]}..." for a in pqmap)
        elif any("signature_ml_dsa_65" in d or "signature_slh_dsa_sha2_192s" in d for d in heads):
            core_keys += ["PQ_SIGNATURES"]
            res["PQ_SIGNATURES"] = "FAIL (heads carry post-quantum signatures but log/keys/keys.json is missing)"
        else:
            res["PQ_SIGNATURES"] = "NOT PRESENT (all log heads in this package predate EnsignLog 2.2)"
            pqfp = None
    elif protocol != "ENSL-EVIDENCE-v1":
        core_keys += ["LOG_CONSISTENCY"]
        res["LOG_CONSISTENCY"] = "FAIL (this " + protocol + " package has no log/ folder)"
    else:
        res["LOG_CONSISTENCY"] = "NOT PRESENT (ENSL-EVIDENCE-v1 package, issued before EnsignLog 2)"
    fp = hashlib.sha256(bytes.fromhex(pub)).hexdigest()
    res["SIGNER_KEY"] = "COMPARE fingerprint " + fp[:16] + "... with the one published by EnsignLog"
    ots = sorted((base / "roots").glob("*.root.ots"))
    ots += sorted((base / "log" / "sth").glob("*.msg.ots")) if (base / "log" / "sth").exists() else []
    res["BITCOIN_TIMESTAMP"] = f"NOT CHECKED HERE ({len(ots)} .ots file(s)): run 'ots verify <file>.ots' on roots/ and log/sth/"
    res["SOURCE_AUTHENTICITY"] = "DOCUMENTED (URL, time and headers in source_manifest.json), not proven by this tool"
    res["INTERPRETATION"] = "NOT TESTED (the certificate's reading of the files is EnsignLog's)"
    print(f"{protocol} verification\n")
    for k, v in res.items():
        print(f"{k:<22} {v}")
    print(f"\nSigner key fingerprint (SHA-256 of the public key): {fp}")
    if pqfp:
        print(f"Post-quantum key fingerprints (SHA-256 of the DER public key): {pqfp}")
    core = all(res[k].startswith("PASS") for k in core_keys)
    print("\nRESULT:", "VERIFIED" if core else "NOT VERIFIED",
          "(integrity, signatures, Merkle inclusion" + (" and the append-only log" if "LOG_INCLUSION" in core_keys else "")
          + "; see the lines above for what this does not cover)")
    print("Run 'python verify.py -v' to see every individual check.")
    sys.exit(0 if core else 1)

if __name__ == "__main__":
    main()
