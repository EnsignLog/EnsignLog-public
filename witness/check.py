#!/usr/bin/env python3
"""EnsignLog 2.1 · testigo externo. Lo ejecuta GitHub Actions en EnsignLog-public, fuera del servidor de EnsignLog.

Comprueba, solo con lo publicado en este repositorio y su historial de git:
  1. Cada cabeza firmada del registro (log/sth/*.json) tiene firma Ed25519 válida con la clave publicada.
  2. Entre cada dos cabezas consecutivas hay una prueba de consistencia RFC 9162 que verifica.
  3. log/entries.json reconstruye exactamente la última cabeza, y cada día coincide con su raíz diaria firmada.
  3b. EnsignLog 2.2: las cabezas con tree_size > pq_required_after_tree_size (keys/keys.json) llevan firmas
     ML-DSA-65 y SLH-DSA-SHA2-192s válidas (OpenSSL 3.5, en OPENSSL_BIN) y las claves públicas tienen la huella publicada.
  4. Solo adición: en el historial de git desde que existe el registro (EnsignLog 2), ningún fichero de log/ ni de roots/ se ha modificado ni borrado
     después de publicarse (salvo los anclajes .ots y anchors.json, que se completan con el tiempo, y log/entries.json, que crece; su
     contenido anterior queda garantizado por las pruebas de consistencia).
Si algo falla, el job falla y GitHub avisa al propietario.
"""
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

def H(b): return hashlib.sha256(b).digest()
def node(l, r): return H(b"\x01" + l + r)
def _k(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k
def mth(lv):
    if not lv: return H(b"")
    if len(lv) == 1: return lv[0]
    k = _k(len(lv)); return node(mth(lv[:k]), mth(lv[k:]))
def leaf(x): return H(b"\x00" + bytes.fromhex(x))

def verify_consistency(first, second, h1, h2, path):        # RFC 9162 2.1.4.2
    if first < 1 or first > second: return False
    if first == second: return not path and h1 == h2
    if first & (first - 1) == 0: path = [h1] + list(path)
    if not path: return False
    fn, sn = first - 1, second - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = node(c, fr); sr = node(c, sr)
            if not fn & 1:
                while fn and not fn & 1: fn >>= 1; sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1; sn >>= 1
    return fr == h1 and sr == h2 and sn == 0

def main():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    repo = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    fails = []
    def check(ok, msg):
        print(("OK    " if ok else "FAIL  ") + msg)
        if not ok: fails.append(msg)
    pub = json.loads((repo / "keys/ed25519.pub").read_text())["public_key_hex"]
    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub))
    def sig_ok(sig, msg):
        try: pk.verify(bytes.fromhex(sig), msg.encode()); return True
        except Exception: return False
    heads = sorted((json.loads(p.read_text()) for p in (repo / "log/sth").glob("*.json")), key=lambda d: d["tree_size"])
    check(bool(heads), f"{len(heads)} signed log head(s) published")
    for d in heads:
        good = d["public_key_hex"] == pub and d["signed_message"] == \
            f"ENSIGNLOG-STH-V2|{d['tree_size']}|{d['root']}|{d['last_day']}|{d['timestamp']}" and sig_ok(d["signature_ed25519"], d["signed_message"])
        msgf = repo / "log/sth" / f"{d['tree_size']:06d}.msg"
        good = good and msgf.exists() and msgf.read_bytes() == d["signed_message"].encode()
        check(good, f"head {d['tree_size']}: signature, message and .msg file")
    for x, y in zip(heads, heads[1:]):
        cf = repo / "log/consistency" / f"{x['tree_size']:06d}-{y['tree_size']:06d}.json"
        ok = cf.exists() and verify_consistency(x["tree_size"], y["tree_size"], bytes.fromhex(x["root"]), bytes.fromhex(y["root"]),
                                                [bytes.fromhex(h) for h in json.loads(cf.read_text())["path"]])
        check(ok, f"head {x['tree_size']} is contained, unchanged, in head {y['tree_size']}")
    kj = repo / "keys/keys.json"
    if kj.exists():
        kd = json.loads(kj.read_text())
        ob = os.environ.get("OPENSSL_BIN", "openssl")
        pqmap = {"ML-DSA-65": ("mldsa65", "signature_ml_dsa_65"), "SLH-DSA-SHA2-192s": ("slhdsa192s", "signature_slh_dsa_sha2_192s")}
        for alg, (stem, _) in pqmap.items():
            der = subprocess.run([ob, "pkey", "-pubin", "-in", str(repo / "keys" / f"{stem}.pub.pem"), "-outform", "DER"],
                                 capture_output=True).stdout
            check(bool(der) and hashlib.sha256(der).hexdigest() == kd["keys"][alg]["fingerprint_sha256"],
                  f"{alg} public key matches its published fingerprint")
        req = [d for d in heads if d["tree_size"] > kd["pq_required_after_tree_size"]]
        with tempfile.TemporaryDirectory() as td:
            for d in req:
                for alg, (stem, field) in pqmap.items():
                    ok = field in d and d.get("pq_public_keys", {}).get(alg) == kd["keys"][alg]["fingerprint_sha256"]
                    if ok:
                        m, sg = os.path.join(td, "m"), os.path.join(td, "s")
                        open(m, "wb").write(d["signed_message"].encode()); open(sg, "wb").write(bytes.fromhex(d[field]))
                        ok = subprocess.run([ob, "pkeyutl", "-verify", "-pubin", "-inkey", str(repo / "keys" / f"{stem}.pub.pem"),
                                             "-rawin", "-in", m, "-sigfile", sg], capture_output=True).returncode == 0
                    check(ok, f"head {d['tree_size']}: {alg} signature")
        print(f"      post-quantum signatures required on heads > {kd['pq_required_after_tree_size']}: {len(req)} head(s) checked")
    elif any("signature_ml_dsa_65" in d for d in heads):
        check(False, "heads carry post-quantum signatures but keys/keys.json is missing")
    if heads:
        entries = json.loads((repo / "log/entries.json").read_text())
        lv = []
        for i, e in enumerate(entries):
            ok = e["index"] == i
            if e["root"]:
                rj = repo / "roots" / e["day"][:4] / e["day"][5:7] / f"{e['day']}.json"
                ok = ok and rj.exists()
                if ok:
                    r = json.loads(rj.read_text())
                    ok = r["root"] == e["root"] and r.get("n_leaves", e["n_leaves"]) == e["n_leaves"] and r["public_key_hex"] == pub and \
                        r["signed_message"] == f"ENSIGNLOG-MERKLE-V1|{e['day']}|{e['root']}" and sig_ok(r["signature_ed25519"], r["signed_message"])
            data = f"ENSL-DAY-V1|{e['day']}|{e['root'] or 'EMPTY'}|{e['n_leaves']}".encode()
            ok = ok and H(b"\x00" + data).hex() == e["leaf_hash"]
            if not ok: check(False, f"log entry {i} ({e['day']}) matches its signed daily root")
            lv.append(bytes.fromhex(e["leaf_hash"]))
        last = heads[-1]
        check(len(lv) >= last["tree_size"] and mth(lv[:last["tree_size"]]).hex() == last["root"],
              f"log/entries.json rebuilds the last head ({last['tree_size']} days, root {last['root'][:16]}...)")
    # solo adición en el historial de git
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout
    base = g("log", "--diff-filter=A", "--format=%H", "--", "log/entries.json").split()
    base = base[-1] if base else None              # primer commit de EnsignLog 2 (el historial anterior es de EnsignLog 1)
    out = g("log", "--format=%h", "--name-status", "--diff-filter=MDR", f"{base}..HEAD", "--", "log", "roots", "keys") if base else ""
    changed, commit = [], ""
    for ln in out.splitlines():
        if ln and "\t" not in ln:
            commit = ln.strip(); continue
        if "\t" in ln:
            path = ln.split("\t")[-1]
            if path.endswith(".ots") or path.endswith("anchors.json") or path == "log/entries.json":
                continue
            changed.append(f"{commit} {ln.split(chr(9))[0]} {path}")
    check(not changed, "append-only history: no published seal, head or proof was ever modified or deleted"
          + ("" if not changed else ": " + "; ".join(changed[:10])))
    print(f"\nWITNESS RESULT: {'OK' if not fails else 'FAIL'} ({len(fails)} failure(s))")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
