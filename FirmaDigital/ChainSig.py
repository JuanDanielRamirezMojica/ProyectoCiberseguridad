"""
ChainSig.py - Firma Digital con Cadena de Custodia
===================================================
Extiende GenSig.py para firmar documentos en cadena.
Cada eslabón incluye:
  - Hash del documento
  - Timestamp ISO 8601 (no-repudio)
  - Hash del eslabón anterior (integridad de cadena)
  - Firma RSA del bloque completo
  - Llave pública del firmante (para verificación autónoma)

El registro se guarda en chain.json (se puede cambiar con --chain).

Uso desde terminal:
    python ChainSig.py <archivo> --signer "Nombre"
    python ChainSig.py <archivo> --signer "Nombre" --privkey private_key.pem
    python ChainSig.py <archivo> --signer "Nombre" --chain mi_cadena.json
"""

import sys
import os
import json
import hashlib
import base64
import argparse
import getpass
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# Importar desde el proyecto existente
from GenSig import generate_keys, sign_file as _sign_bytes_raw
from GenSig import save_private_key, load_private_key, save_public_key

DEFAULT_CHAIN = "chain.json"
GENESIS_HASH  = "0" * 64   # Hash previo del primer eslabón

# ─────────────────────────────────────────────
# UTILIDADES
# ─────────────────────────────────────────────

def hash_file(filepath: str) -> str:
    """SHA-256 del contenido del archivo, retorna hex string."""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()

def hash_block(doc_hash: str, timestamp: str, prev_hash: str, signer: str) -> str:
    """
    SHA-256 del contenido del bloque (sin la firma).
    Esto es lo que se firma con RSA.
    """
    block_content = f"{doc_hash}|{timestamp}|{prev_hash}|{signer}"
    return hashlib.sha256(block_content.encode()).hexdigest()

def sign_bytes(private_key, data: bytes) -> bytes:
    """Firma bytes arbitrarios con RSA-PSS + SHA-256."""
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

def pubkey_to_b64(public_key) -> str:
    """Serializa llave pública PEM a base64 para almacenar en JSON."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode()

# ─────────────────────────────────────────────
# CARGA / GUARDADO DE CADENA
# ─────────────────────────────────────────────

def load_chain(chain_path: str) -> list:
    if not os.path.exists(chain_path):
        return []
    with open(chain_path, "r", encoding="utf-8") as f:
        return json.load(f)

def save_chain(chain: list, chain_path: str):
    with open(chain_path, "w", encoding="utf-8") as f:
        json.dump(chain, f, indent=2, ensure_ascii=False)

# ─────────────────────────────────────────────
# LÓGICA PRINCIPAL
# ─────────────────────────────────────────────

def add_to_chain(doc_path: str, signer_name: str,
                 private_key=None, chain_path: str = DEFAULT_CHAIN) -> dict:
    """
    Agrega un eslabón a la cadena de custodia.

    Parámetros
    ----------
    doc_path     : ruta al documento a firmar
    signer_name  : nombre del firmante (se embebe en el bloque)
    private_key  : objeto llave privada (si None, se genera nueva)
    chain_path   : ruta al archivo chain.json

    Retorna el nuevo eslabón como dict.
    """
    chain = load_chain(chain_path)

    # ── Calcular prev_hash ──────────────────────────────────────────────────────
    if chain:
        prev_hash = chain[-1]["block_hash"]
        index     = chain[-1]["index"] + 1
    else:
        prev_hash = GENESIS_HASH
        index     = 0

    # ── Timestamp UTC ───────────────────────────────────────────────────────────
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ── Hash del documento ──────────────────────────────────────────────────────
    doc_hash = hash_file(doc_path)

    # ── Llave privada / pública ─────────────────────────────────────────────────
    if private_key is None:
        private_key, _ = generate_keys()

    public_key   = private_key.public_key()
    pubkey_b64   = pubkey_to_b64(public_key)

    # ── Hash del bloque (lo que se firma) ───────────────────────────────────────
    blk_hash = hash_block(doc_hash, timestamp, prev_hash, signer_name)

    # ── Firma RSA del hash del bloque ───────────────────────────────────────────
    signature_bytes = sign_bytes(private_key, blk_hash.encode())
    signature_b64   = base64.b64encode(signature_bytes).decode()

    # ── Construir eslabón ───────────────────────────────────────────────────────
    link = {
        "index"      : index,
        "signer"     : signer_name,
        "timestamp"  : timestamp,
        "doc_name"   : os.path.basename(doc_path),
        "doc_hash"   : doc_hash,
        "prev_hash"  : prev_hash,
        "block_hash" : blk_hash,
        "signature"  : signature_b64,
        "public_key" : pubkey_b64,
    }

    chain.append(link)
    save_chain(chain, chain_path)
    return link

# ─────────────────────────────────────────────
# MAIN CLI
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Agrega un eslabón a la cadena de custodia de un documento."
    )
    parser.add_argument("document",            help="Archivo a firmar")
    parser.add_argument("--signer", required=True, help='Nombre del firmante (ej: "Juan Ramirez")')
    parser.add_argument("--privkey",           help="Ruta a llave privada .pem existente (opcional)")
    parser.add_argument("--chain",  default=DEFAULT_CHAIN, help=f"Archivo de cadena (default: {DEFAULT_CHAIN})")
    args = parser.parse_args()

    if not os.path.exists(args.document):
        print(f"[ERROR] No se encontró el archivo: {args.document}")
        sys.exit(1)

    print("=" * 60)
    print("   CADENA DE CUSTODIA — AGREGAR ESLABÓN")
    print("=" * 60)

    # Cargar o generar llave privada
    private_key = None
    if args.privkey:
        if not os.path.exists(args.privkey):
            print(f"[ERROR] No se encontró la llave privada: {args.privkey}")
            sys.exit(1)
        pwd = getpass.getpass(f"    Contraseña para {args.privkey}: ")
        try:
            private_key = load_private_key(args.privkey, password=pwd)
        except Exception as e:
            print(f"[ERROR] No se pudo cargar la llave privada: {e}")
            sys.exit(1)
    else:
        print("[*] No se indicó llave privada — se generará una nueva.")
        private_key, _ = generate_keys()
        resp = input("[?] ¿Guardar la llave privada para reutilizarla? (s/n): ").strip().lower()
        if resp == "s":
            dest = input("    Nombre de archivo (default: private_key.pem): ").strip() or "private_key.pem"
            save_private_key(private_key, filename=dest)

    # Agregar eslabón
    link = add_to_chain(
        doc_path    = args.document,
        signer_name = args.signer,
        private_key = private_key,
        chain_path  = args.chain,
    )

    print("=" * 60)
    print(f"[✓] Eslabón #{link['index']} agregado a la cadena.")
    print(f"    Firmante  : {link['signer']}")
    print(f"    Timestamp : {link['timestamp']}")
    print(f"    Doc hash  : {link['doc_hash'][:16]}...")
    print(f"    Blk hash  : {link['block_hash'][:16]}...")
    print(f"    Cadena    : {args.chain}")
    print("=" * 60)

if __name__ == "__main__":
    main()