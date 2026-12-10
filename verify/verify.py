#!/usr/bin/env python3
"""Independent verifier for ENSL-EVIDENCE-v1 packages (EnsignLog). It does not contact EnsignLog.
Requirements: Python 3.9+ and the "cryptography" package (pip install cryptography). Optional: the OpenTimestamps
client to check the Bitcoin anchor ("ots verify roots/<day>.root.ots").
Usage: python verify.py   (inside the unzipped package folder)

It reports each check separately, so you can see what has been proven and what still depends on EnsignLog."""
import hashlib, json, sys
from pathlib import Path

def H(b): return hashlib.sha256(b).digest()
def leaf(x): return H(b"\x00" + bytes.fromhex(x))
def node(l, r): return H(b"\x01" + l + r)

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
    fp = hashlib.sha256(bytes.fromhex(pub)).hexdigest()
    res["SIGNER_KEY"] = "COMPARE fingerprint " + fp[:16] + "... with the one published by EnsignLog"
    ots = sorted((base / "roots").glob("*.root.ots"))
    res["BITCOIN_TIMESTAMP"] = f"NOT CHECKED HERE ({len(ots)} .ots file(s)): run 'ots verify roots/<day>.root.ots'"
    res["SOURCE_AUTHENTICITY"] = "DOCUMENTED (URL, time and headers in source_manifest.json), not proven by this tool"
    res["INTERPRETATION"] = "NOT TESTED (the certificate's reading of the files is EnsignLog's)"
    print("ENSL-EVIDENCE-v1 verification\n")
    for k, v in res.items():
        print(f"{k:<22} {v}")
    print(f"\nSigner key fingerprint (SHA-256 of the public key): {fp}")
    core = all(res[k].startswith("PASS") for k in ("EVIDENCE_COMPLETENESS", "SIGNATURE_VALIDITY", "PACKAGE_INTEGRITY",
                                                   "ROOT_SIGNATURES", "MERKLE_INCLUSION"))
    print("\nRESULT:", "VERIFIED" if core else "NOT VERIFIED",
          "(integrity, signatures and Merkle inclusion; see the lines above for what this does not cover)")
    print("Run 'python verify.py -v' to see every individual check.")
    sys.exit(0 if core else 1)

if __name__ == "__main__":
    main()
