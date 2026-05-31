"""
ChainVer.py - Verificación de Cadena de Custodia
=================================================
Verifica la integridad completa de una cadena de custodia (chain.json).
Para cada eslabón comprueba:
  1. Que el hash del documento coincida (integridad del archivo)
  2. Que el prev_hash coincida con el block_hash del eslabón anterior
  3. Que el block_hash sea correcto (no fue manipulado en el JSON)
  4. Que la firma RSA del bloque sea válida

En caso de falla, reporta el tipo de ataque detectado.

Uso desde terminal:
    python ChainVer.py <documento>
    python ChainVer.py <documento> --chain mi_cadena.json
    python ChainVer.py <documento> --chain chain.json --report reporte.txt
"""

import sys
import os
import json
import hashlib
import base64
import argparse
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

from ChainSig import hash_block, DEFAULT_CHAIN

# ─────────────────────────────────────────────
# TIPOS DE DIAGNÓSTICO
# ─────────────────────────────────────────────

DIAG_OK              = "OK"
DIAG_DOC_ALTERED     = "DOCUMENTO ALTERADO"
DIAG_CHAIN_BROKEN    = "CADENA CORTADA"
DIAG_BLOCK_TAMPERED  = "BLOQUE MANIPULADO"
DIAG_SIG_INVALID     = "FIRMA RSA INVÁLIDA"
DIAG_BACKDATING      = "POSIBLE BACKDATING"

# ─────────────────────────────────────────────
# VERIFICACIÓN DE UN ESLABÓN
# ─────────────────────────────────────────────

def _load_pubkey_from_b64(b64_str: str):
    pem = base64.b64decode(b64_str)
    return serialization.load_pem_public_key(pem)

def _hash_file(filepath: str) -> str:
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()

def verify_link(link: dict, prev_link: dict | None, doc_path: str) -> dict:
    """
    Verifica un eslabón individual.

    Retorna un dict con:
        index      : int
        signer     : str
        timestamp  : str
        status     : DIAG_OK | DIAG_*
        details    : lista de strings con diagnóstico detallado
        ok         : bool
    """
    idx     = link["index"]
    result  = {"index": idx, "signer": link["signer"],
                "timestamp": link["timestamp"], "details": [], "ok": True}
    errors  = []

    # ── 1. Integridad del documento ─────────────────────────────────────────────
    actual_doc_hash = _hash_file(doc_path)
    if actual_doc_hash != link["doc_hash"]:
        errors.append((DIAG_DOC_ALTERED,
                        f"Hash del documento no coincide en eslabón #{idx}. "
                        f"El archivo '{link['doc_name']}' fue modificado después de ser firmado."))

    # ── 2. Continuidad de la cadena (prev_hash) ─────────────────────────────────
    if prev_link is None:
        expected_prev = "0" * 64
    else:
        expected_prev = prev_link["block_hash"]

    if link["prev_hash"] != expected_prev:
        errors.append((DIAG_CHAIN_BROKEN,
                        f"El eslabón #{idx} no encadena con el anterior. "
                        f"Se esperaba prev_hash={expected_prev[:16]}... "
                        f"pero se encontró {link['prev_hash'][:16]}..."))

    # ── 3. Integridad del block_hash almacenado ─────────────────────────────────
    expected_blk = hash_block(
        link["doc_hash"], link["timestamp"],
        link["prev_hash"], link["signer"]
    )
    if expected_blk != link["block_hash"]:
        errors.append((DIAG_BLOCK_TAMPERED,
                        f"El block_hash del eslabón #{idx} fue modificado directamente en el JSON. "
                        f"Posible intento de reescribir la historia."))

    # ── 4. Firma RSA del bloque ─────────────────────────────────────────────────
    try:
        public_key = _load_pubkey_from_b64(link["public_key"])
        sig_bytes  = base64.b64decode(link["signature"])
        public_key.verify(
            sig_bytes,
            link["block_hash"].encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except InvalidSignature:
        errors.append((DIAG_SIG_INVALID,
                        f"La firma RSA del eslabón #{idx} ({link['signer']}) no es válida. "
                        f"La llave privada usada no corresponde a la llave pública registrada, "
                        f"o el bloque fue alterado."))
    except Exception as e:
        errors.append((DIAG_SIG_INVALID,
                        f"Error al verificar firma del eslabón #{idx}: {e}"))

    # ── 5. Detección de backdating (heurística) ─────────────────────────────────
    if prev_link is not None:
        try:
            t_prev = datetime.fromisoformat(prev_link["timestamp"].replace("Z", "+00:00"))
            t_curr = datetime.fromisoformat(link["timestamp"].replace("Z", "+00:00"))
            if t_curr <= t_prev:
                errors.append((DIAG_BACKDATING,
                                f"El timestamp del eslabón #{idx} ({link['timestamp']}) "
                                f"no es posterior al eslabón anterior ({prev_link['timestamp']}). "
                                f"Posible manipulación de fechas (backdating)."))
        except ValueError:
            pass  # timestamp malformado se ignora en heurística

    # ── Consolidar resultado ────────────────────────────────────────────────────
    if errors:
        result["ok"]      = False
        result["status"]  = errors[0][0]   # diagnóstico principal = primer error
        result["details"] = [f"[{diag}] {msg}" for diag, msg in errors]
    else:
        result["status"]  = DIAG_OK
        result["details"] = [f"Eslabón #{idx} íntegro. Firmante: {link['signer']} · {link['timestamp']}"]

    return result

# ─────────────────────────────────────────────
# VERIFICACIÓN COMPLETA DE LA CADENA
# ─────────────────────────────────────────────

def verify_chain(doc_path: str, chain_path: str = DEFAULT_CHAIN) -> dict:
    """
    Verifica toda la cadena para el documento dado.

    Retorna:
        chain_ok : bool — True solo si TODOS los eslabones son válidos
        results  : lista de resultados por eslabón
        summary  : string resumen
    """
    if not os.path.exists(chain_path):
        return {"chain_ok": False, "results": [],
                "summary": f"No se encontró el archivo de cadena: {chain_path}"}

    with open(chain_path, "r", encoding="utf-8") as f:
        chain = json.load(f)

    if not chain:
        return {"chain_ok": False, "results": [],
                "summary": "La cadena está vacía."}

    results   = []
    chain_ok  = True

    for i, link in enumerate(chain):
        prev = chain[i - 1] if i > 0 else None
        res  = verify_link(link, prev, doc_path)
        results.append(res)
        if not res["ok"]:
            chain_ok = False

    total   = len(results)
    valid   = sum(1 for r in results if r["ok"])
    invalid = total - valid

    if chain_ok:
        summary = (f"Cadena íntegra: {total} eslabón(es) válido(s). "
                   f"El documento no ha sido alterado y la cadena de custodia es auténtica.")
    else:
        summary = (f"¡Cadena comprometida! {invalid} eslabón(es) fallido(s) de {total}. "
                   f"Ver diagnóstico por eslabón para detalles.")

    return {"chain_ok": chain_ok, "results": results, "summary": summary}

# ─────────────────────────────────────────────
# FORMATO DE REPORTE
# ─────────────────────────────────────────────

def format_report(verification: dict, chain_path: str, doc_path: str) -> str:
    lines = []
    sep   = "=" * 60

    lines.append(sep)
    lines.append("   REPORTE DE VERIFICACIÓN — CADENA DE CUSTODIA")
    lines.append(sep)
    lines.append(f"Documento : {os.path.basename(doc_path)}")
    lines.append(f"Cadena    : {chain_path}")
    lines.append(f"Fecha     : {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append("")

    for res in verification["results"]:
        icon = "✓" if res["ok"] else "✗"
        lines.append(f"  [{icon}] Eslabón #{res['index']} — {res['signer']} — {res['timestamp']}")
        for detail in res["details"]:
            lines.append(f"       {detail}")

    lines.append("")
    lines.append(sep)
    if verification["chain_ok"]:
        lines.append("[✓] RESULTADO: " + verification["summary"])
    else:
        lines.append("[✗] RESULTADO: " + verification["summary"])
    lines.append(sep)
    return "\n".join(lines)

# ─────────────────────────────────────────────
# MAIN CLI
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Verifica la cadena de custodia de un documento."
    )
    parser.add_argument("document",           help="Archivo cuya cadena se verifica")
    parser.add_argument("--chain", default=DEFAULT_CHAIN,
                        help=f"Archivo de cadena (default: {DEFAULT_CHAIN})")
    parser.add_argument("--report",           help="Guarda el reporte en un archivo de texto")
    args = parser.parse_args()

    if not os.path.exists(args.document):
        print(f"[ERROR] No se encontró el documento: {args.document}")
        sys.exit(1)

    result = verify_chain(args.document, args.chain)
    report = format_report(result, args.chain, args.document)

    print(report)

    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"\n[+] Reporte guardado en: {args.report}")

    sys.exit(0 if result["chain_ok"] else 1)

if __name__ == "__main__":
    main()