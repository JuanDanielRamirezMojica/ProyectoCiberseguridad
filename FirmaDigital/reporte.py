"""
reporte.py - Generación de Reporte de Auditoría
================================================
Genera un reporte de auditoría firmado digitalmente.
El reporte incluye metadata del documento, tabla de eslabones,
alertas de seguridad y su propio hash para verificar integridad.
Relacionado con OWASP A09: Security Logging & Alerting Failures.

Uso desde terminal:
    python reporte.py <documento> --chain chain.json --out reporte.txt
"""

import os
import sys
import json
import hashlib
import argparse
from datetime import datetime, timezone

from ChainVer import verify_chain, format_report

# ─────────────────────────────────────────────
# GENERACIÓN DEL REPORTE
# ─────────────────────────────────────────────

def generar_reporte(doc_path: str, chain_path: str) -> str:
    """
    Genera el texto completo del reporte de auditoría.
    OWASP A09: evidencia exportable con alertas clasificadas.
    """
    ahora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ── Verificar la cadena ─────────────────────────────────────────────────────
    verificacion = verify_chain(doc_path, chain_path)
    chain        = _load_chain(chain_path)

    # ── Hash actual del documento ───────────────────────────────────────────────
    doc_hash_actual = _hash_file(doc_path)

    # ── Construir reporte ───────────────────────────────────────────────────────
    sep  = "=" * 68
    sep2 = "─" * 68
    lines = []

    lines += [
        sep,
        "   REPORTE DE AUDITORÍA — CADENA DE CUSTODIA DIGITAL",
        "   Relacionado con OWASP A09: Security Logging & Alerting Failures",
        sep,
        "",
        "1. METADATA DEL DOCUMENTO",
        sep2,
        f"   Nombre          : {os.path.basename(doc_path)}",
        f"   Ruta            : {os.path.abspath(doc_path)}",
        f"   Hash actual     : {doc_hash_actual}",
        f"   Archivo cadena  : {os.path.abspath(chain_path)}",
        f"   Total eslabones : {len(chain)}",
        f"   Generado el     : {ahora}",
        "",
    ]

    # ── Firmantes únicos ────────────────────────────────────────────────────────
    firmantes = {}
    for link in chain:
        s = link["signer"]
        if s not in firmantes:
            firmantes[s] = {"primera": link["timestamp"], "ultima": link["timestamp"],
                            "count": 0}
        firmantes[s]["ultima"] = link["timestamp"]
        firmantes[s]["count"] += 1

    lines += ["2. FIRMANTES REGISTRADOS EN LA CADENA", sep2]
    for nombre, info in firmantes.items():
        lines.append(f"   {nombre:<25} {info['count']} firma(s)   "
                     f"primera: {info['primera']}   última: {info['ultima']}")
    lines.append("")

    # ── Tabla de eslabones ──────────────────────────────────────────────────────
    lines += ["3. TABLA DE ESLABONES", sep2,
              f"   {'#':<4} {'FIRMANTE':<22} {'TIMESTAMP':<22} {'ESTADO':<22} {'BLK HASH (16)'}"]
    lines.append("   " + "─" * 62)

    results_by_idx = {r["index"]: r for r in verificacion["results"]}

    for link in chain:
        idx    = link["index"]
        res    = results_by_idx.get(idx)
        estado = res["status"] if res else "NO VERIFICADO"
        icon   = "✓" if (res and res["ok"]) else "✗"
        lines.append(
            f"   {icon} {idx:<3} {link['signer']:<22} "
            f"{link['timestamp']:<22} {estado:<22} "
            f"{link['block_hash'][:16]}..."
        )
    lines.append("")

    # ── Sección de alertas ──────────────────────────────────────────────────────
    alertas = [r for r in verificacion["results"] if not r["ok"]]
    lines += ["4. ALERTAS DE SEGURIDAD", sep2]

    if not alertas:
        lines.append("   ✓ Sin alertas. Todos los eslabones son válidos.")
    else:
        lines.append(f"   ⚠ Se detectaron {len(alertas)} alerta(s):\n")
        for res in alertas:
            lines.append(f"   [ESLABÓN #{res['index']}] Firmante: {res['signer']}")
            lines.append(f"   Diagnóstico principal: {res['status']}")
            for detail in res["details"]:
                lines.append(f"      → {detail}")
            lines.append("")

    lines += ["", "5. RESULTADO FINAL", sep2]
    if verificacion["chain_ok"]:
        lines.append(f"   ✓ CADENA ÍNTEGRA: {verificacion['summary']}")
    else:
        lines.append(f"   ✗ CADENA COMPROMETIDA: {verificacion['summary']}")

    lines += ["", sep,
              "   FIN DEL REPORTE",
              sep, ""]

    reporte_texto = "\n".join(lines)

    # ── Hash del propio reporte (OWASP A09: integridad del log) ─────────────────
    reporte_hash = hashlib.sha256(reporte_texto.encode()).hexdigest()
    reporte_texto += (
        f"\nHASH DE INTEGRIDAD DE ESTE REPORTE (SHA-256):\n"
        f"{reporte_hash}\n"
        f"(Verifique este hash para confirmar que el reporte no fue alterado)\n"
    )

    return reporte_texto


def guardar_reporte(reporte_texto: str, out_path: str):
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(reporte_texto)


# ─────────────────────────────────────────────
# UTILIDADES INTERNAS
# ─────────────────────────────────────────────

def _load_chain(chain_path: str) -> list:
    with open(chain_path, "r", encoding="utf-8") as f:
        return json.load(f)

def _hash_file(filepath: str) -> str:
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


# ─────────────────────────────────────────────
# MAIN CLI
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Genera reporte de auditoría de la cadena de custodia."
    )
    parser.add_argument("document",           help="Documento auditado")
    parser.add_argument("--chain", required=True, help="Archivo chain.json")
    parser.add_argument("--out",   required=True, help="Archivo de salida del reporte")
    args = parser.parse_args()

    for f in [args.document, args.chain]:
        if not os.path.exists(f):
            print(f"[ERROR] No se encontró: {f}")
            sys.exit(1)

    reporte = generar_reporte(args.document, args.chain)
    guardar_reporte(reporte, args.out)
    print(reporte)
    print(f"\n[✓] Reporte guardado en: {args.out}")

if __name__ == "__main__":
    main()