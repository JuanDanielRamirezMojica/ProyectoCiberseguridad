"""
identidades.py - Gestión de Identidades y Roles
================================================
Directorio de firmantes autorizados con verificación criptográfica.
Relacionado con OWASP A07 (Authentication Failures) y
A01 (Broken Access Control).

Uso desde terminal:
    python identidades.py --list
    python identidades.py --add "Juan Ramirez" --rol redactor --pubkey public_key.pem
    python identidades.py --revoke "Juan Ramirez"
"""

import os
import sys
import json
import base64
import argparse
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

DEFAULT_ID_FILE = "identidades.json"

ROLES_VALIDOS = ["redactor", "revisor", "aprobador", "auditor"]

# ─────────────────────────────────────────────
# CARGA / GUARDADO
# ─────────────────────────────────────────────

def load_identidades(path: str = DEFAULT_ID_FILE) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def save_identidades(identidades: dict, path: str = DEFAULT_ID_FILE):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(identidades, f, indent=2, ensure_ascii=False)

# ─────────────────────────────────────────────
# OPERACIONES
# ─────────────────────────────────────────────

def registrar_identidad(nombre: str, rol: str, pubkey_path: str,
                        id_path: str = DEFAULT_ID_FILE) -> dict:
    """
    Registra un nuevo firmante autorizado.
    Guarda su llave pública (PEM en base64) y rol.
    OWASP A07: solo identidades registradas pueden firmar.
    """
    if rol not in ROLES_VALIDOS:
        raise ValueError(f"Rol inválido '{rol}'. Válidos: {ROLES_VALIDOS}")

    with open(pubkey_path, "rb") as f:
        pubkey_pem = f.read()

    # Validar que es una llave pública real
    serialization.load_pem_public_key(pubkey_pem)

    identidades = load_identidades(id_path)

    entrada = {
        "nombre"     : nombre,
        "rol"        : rol,
        "public_key" : base64.b64encode(pubkey_pem).decode(),
        "registrado" : datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "activo"     : True,
    }

    identidades[nombre] = entrada
    save_identidades(identidades, id_path)
    return entrada


def registrar_identidad_desde_b64(nombre: str, rol: str, pubkey_b64: str,
                                   id_path: str = DEFAULT_ID_FILE) -> dict:
    """Igual que registrar_identidad pero recibe la llave ya en base64 (desde la GUI)."""
    if rol not in ROLES_VALIDOS:
        raise ValueError(f"Rol inválido '{rol}'. Válidos: {ROLES_VALIDOS}")

    pubkey_pem = base64.b64decode(pubkey_b64)
    serialization.load_pem_public_key(pubkey_pem)

    identidades = load_identidades(id_path)
    entrada = {
        "nombre"     : nombre,
        "rol"        : rol,
        "public_key" : pubkey_b64,
        "registrado" : datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "activo"     : True,
    }
    identidades[nombre] = entrada
    save_identidades(identidades, id_path)
    return entrada


def revocar_identidad(nombre: str, id_path: str = DEFAULT_ID_FILE) -> bool:
    """
    Marca una identidad como inactiva (no la borra para mantener auditoría).
    OWASP A01: control de acceso — revocar no borra el historial.
    """
    identidades = load_identidades(id_path)
    if nombre not in identidades:
        return False
    identidades[nombre]["activo"] = False
    identidades[nombre]["revocado"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    save_identidades(identidades, id_path)
    return True


def verificar_identidad(nombre: str, public_key_b64: str,
                        id_path: str = DEFAULT_ID_FILE) -> dict:
    """
    Verifica que:
      1. El nombre está registrado
      2. La identidad está activa (no revocada)
      3. La llave pública coincide con la registrada

    Retorna dict con ok: bool y reason: str.
    OWASP A07: verifica identidad criptográficamente, no solo por nombre.
    """
    identidades = load_identidades(id_path)

    if nombre not in identidades:
        return {"ok": False, "reason": f"Firmante '{nombre}' no está registrado en el directorio de identidades."}

    entrada = identidades[nombre]

    if not entrada.get("activo", True):
        revocado_en = entrada.get("revocado", "fecha desconocida")
        return {"ok": False, "reason": f"La identidad de '{nombre}' fue revocada el {revocado_en}."}

    if entrada["public_key"] != public_key_b64:
        return {"ok": False, "reason": (
            f"La llave pública usada por '{nombre}' NO coincide con la registrada. "
            f"Posible suplantación de identidad (OWASP A07)."
        )}

    return {"ok": True, "reason": "ok", "rol": entrada["rol"],
            "registrado": entrada["registrado"]}


def get_identidad(nombre: str, id_path: str = DEFAULT_ID_FILE) -> dict | None:
    identidades = load_identidades(id_path)
    return identidades.get(nombre)


# ─────────────────────────────────────────────
# MAIN CLI
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Gestión de identidades autorizadas.")
    parser.add_argument("--list",   action="store_true", help="Listar identidades")
    parser.add_argument("--add",    metavar="NOMBRE",    help="Registrar nueva identidad")
    parser.add_argument("--revoke", metavar="NOMBRE",    help="Revocar identidad")
    parser.add_argument("--rol",    help="Rol del firmante (con --add)")
    parser.add_argument("--pubkey", help="Ruta a llave pública .pem (con --add)")
    parser.add_argument("--idfile", default=DEFAULT_ID_FILE)
    args = parser.parse_args()

    if args.list:
        ids = load_identidades(args.idfile)
        if not ids:
            print("No hay identidades registradas.")
            return
        print(f"{'NOMBRE':<25} {'ROL':<12} {'ESTADO':<10} {'REGISTRADO'}")
        print("─" * 70)
        for nombre, d in ids.items():
            estado = "ACTIVO" if d.get("activo") else "REVOCADO"
            print(f"{nombre:<25} {d['rol']:<12} {estado:<10} {d['registrado']}")

    elif args.add:
        if not args.rol or not args.pubkey:
            print("[ERROR] Se requiere --rol y --pubkey para registrar.")
            sys.exit(1)
        entry = registrar_identidad(args.add, args.rol, args.pubkey, args.idfile)
        print(f"[✓] Identidad registrada: {args.add} ({args.rol})")

    elif args.revoke:
        ok = revocar_identidad(args.revoke, args.idfile)
        if ok:
            print(f"[✓] Identidad revocada: {args.revoke}")
        else:
            print(f"[✗] No se encontró la identidad: {args.revoke}")

    else:
        parser.print_help()

if __name__ == "__main__":
    main()