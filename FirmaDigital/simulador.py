"""
simulador.py - Simulador de Ataques a la Cadena de Custodia
============================================================
Ejecuta ataques controlados sobre una COPIA de la cadena,
nunca sobre los archivos reales. Relacionado con:
  - OWASP A04: Cryptographic Failures
  - OWASP A07: Authentication Failures
  - OWASP A08: Software or Data Integrity Failures

Cada ataque retorna un dict con:
    ataque      : nombre del ataque
    owasp       : categoría OWASP relacionada
    descripcion : qué hizo el ataque
    cadena_mod  : la cadena modificada (lista) para pasar a ChainVer
    doc_mod     : ruta al documento modificado (o None si no aplica)
"""

import os
import json
import copy
import base64
import hashlib
import shutil
import tempfile
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# ─────────────────────────────────────────────
# UTILIDADES INTERNAS
# ─────────────────────────────────────────────

def _load_chain(chain_path: str) -> list:
    with open(chain_path, "r", encoding="utf-8") as f:
        return json.load(f)

def _deep_copy_chain(chain: list) -> list:
    return copy.deepcopy(chain)

def _copy_doc(doc_path: str) -> str:
    """Copia el documento a un archivo temporal y retorna la ruta."""
    suffix = os.path.splitext(doc_path)[1]
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    shutil.copy2(doc_path, tmp.name)
    tmp.close()
    return tmp.name

def _gen_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def _pubkey_to_b64(public_key) -> str:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode()

def _sign_block(private_key, block_hash: str) -> str:
    sig = private_key.sign(
        block_hash.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return base64.b64encode(sig).decode()

# ─────────────────────────────────────────────
# ATAQUES
# ─────────────────────────────────────────────

def ataque_alterar_documento(chain_path: str, doc_path: str) -> dict:
    """
    OWASP A08 — Software or Data Integrity Failures
    Modifica 1 byte del documento. La cadena queda intacta pero
    el hash del doc ya no coincide con ningún eslabón.
    """
    chain    = _load_chain(chain_path)
    doc_copy = _copy_doc(doc_path)

    with open(doc_copy, "rb") as f:
        data = bytearray(f.read())

    # Cambia el último byte por su complemento
    if data:
        data[-1] ^= 0xFF
    with open(doc_copy, "wb") as f:
        f.write(bytes(data))

    return {
        "ataque"      : "Alterar Documento",
        "owasp"       : "A08 – Software or Data Integrity Failures",
        "descripcion" : (
            "Se modificó 1 byte del documento original. "
            "El hash del archivo ya no coincide con el registrado en ningún eslabón. "
            "ChainVer reportará DOCUMENTO ALTERADO en todos los eslabones."
        ),
        "cadena_mod"  : _deep_copy_chain(chain),
        "doc_mod"     : doc_copy,
        "eslabones_afectados": list(range(len(chain))),
    }


def ataque_falsificar_firmante(chain_path: str, doc_path: str,
                                eslabón: int = 0) -> dict:
    """
    OWASP A07 — Authentication Failures
    Cambia el nombre del firmante en el JSON. La firma RSA ya no
    corresponde al bloque (porque el nombre es parte del hash del bloque).
    """
    chain = _load_chain(chain_path)
    mod   = _deep_copy_chain(chain)

    original = mod[eslabón]["signer"]
    mod[eslabón]["signer"] = "Atacante Desconocido"

    return {
        "ataque"      : "Falsificar Firmante",
        "owasp"       : "A07 – Authentication Failures",
        "descripcion" : (
            f"Se reemplazó el nombre del firmante del eslabón #{eslabón} "
            f"('{original}' → 'Atacante Desconocido'). "
            f"El block_hash ya no coincide porque el nombre es parte del bloque firmado. "
            f"ChainVer reportará BLOQUE MANIPULADO y FIRMA RSA INVÁLIDA."
        ),
        "cadena_mod"  : mod,
        "doc_mod"     : None,
        "eslabones_afectados": [eslabón],
    }


def ataque_reescribir_hash(chain_path: str, doc_path: str,
                            eslabón: int = 0) -> dict:
    """
    OWASP A08 — Software or Data Integrity Failures
    Edita el doc_hash directamente en el JSON para intentar
    ocultar que el documento fue alterado.
    """
    chain = _load_chain(chain_path)
    mod   = _deep_copy_chain(chain)

    original_hash = mod[eslabón]["doc_hash"]
    # Hash falso: SHA256 de bytes aleatorios simulando otro documento
    fake_hash = hashlib.sha256(b"documento_falso_del_atacante").hexdigest()
    mod[eslabón]["doc_hash"] = fake_hash

    return {
        "ataque"      : "Reescribir Hash del Documento",
        "owasp"       : "A08 – Software or Data Integrity Failures",
        "descripcion" : (
            f"Se reemplazó el doc_hash del eslabón #{eslabón} directamente en el JSON "
            f"para intentar ocultar una modificación del documento. "
            f"Sin embargo, el block_hash ya no es consistente con el nuevo doc_hash. "
            f"ChainVer reportará BLOQUE MANIPULADO."
        ),
        "cadena_mod"  : mod,
        "doc_mod"     : None,
        "eslabones_afectados": [eslabón],
    }


def ataque_backdating(chain_path: str, doc_path: str,
                      eslabón: int = -1) -> dict:
    """
    OWASP A04 — Cryptographic Failures
    Retrocede el timestamp del último eslabón para simular
    que la firma ocurrió antes de lo real (backdating).
    """
    chain = _load_chain(chain_path)
    mod   = _deep_copy_chain(chain)

    idx = eslabón if eslabón >= 0 else len(mod) - 1
    original_ts = mod[idx]["timestamp"]

    # Retrocede 30 días
    dt_orig = datetime.fromisoformat(original_ts.replace("Z", "+00:00"))
    fake_dt = dt_orig.replace(year=dt_orig.year - 1)
    mod[idx]["timestamp"] = fake_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "ataque"      : "Backdating (falsificación de timestamp)",
        "owasp"       : "A04 – Cryptographic Failures",
        "descripcion" : (
            f"Se alteró el timestamp del eslabón #{idx} de '{original_ts}' "
            f"a '{mod[idx]['timestamp']}' para simular que la firma "
            f"ocurrió antes de lo real. "
            f"ChainVer detectará POSIBLE BACKDATING y BLOQUE MANIPULADO."
        ),
        "cadena_mod"  : mod,
        "doc_mod"     : None,
        "eslabones_afectados": [idx],
    }


def ataque_firma_llave_incorrecta(chain_path: str, doc_path: str,
                                   eslabón: int = 0) -> dict:
    """
    OWASP A04 + A07 — Cryptographic Failures + Authentication Failures
    Re-firma el bloque con una llave privada completamente diferente.
    La llave pública que queda en el JSON no corresponde a la firma.
    """
    chain = _load_chain(chain_path)
    mod   = _deep_copy_chain(chain)

    # Generar llave atacante
    attacker_key    = _gen_rsa_key()
    attacker_pubkey = _pubkey_to_b64(attacker_key.public_key())

    # Firmar el block_hash original con la llave del atacante
    fake_sig = _sign_block(attacker_key, mod[eslabón]["block_hash"])

    # Guardar la firma falsa PERO la llave pública ORIGINAL (inconsistencia)
    mod[eslabón]["signature"] = fake_sig
    # No tocamos public_key → la verificación falla porque firma ≠ llave pública

    return {
        "ataque"      : "Firma con Llave Incorrecta",
        "owasp"       : "A04 – Cryptographic Failures / A07 – Authentication Failures",
        "descripcion" : (
            f"Se reemplazó la firma del eslabón #{eslabón} con una generada "
            f"por una llave privada diferente (del atacante). "
            f"La llave pública registrada en el JSON es la original, "
            f"por lo que la verificación RSA falla. "
            f"ChainVer reportará FIRMA RSA INVÁLIDA."
        ),
        "cadena_mod"  : mod,
        "doc_mod"     : None,
        "eslabones_afectados": [eslabón],
    }


def ataque_cortar_cadena(chain_path: str, doc_path: str,
                          eslabón: int = 1) -> dict:
    """
    OWASP A08 — Software or Data Integrity Failures
    Modifica el prev_hash de un eslabón para cortar el enlace
    con el eslabón anterior, simulando la inserción de un eslabón falso.
    """
    chain = _load_chain(chain_path)
    if len(chain) < 2:
        return {
            "ataque": "Cortar Cadena",
            "owasp" : "A08 – Software or Data Integrity Failures",
            "descripcion": "Se necesitan al menos 2 eslabones para este ataque.",
            "cadena_mod": _deep_copy_chain(chain),
            "doc_mod": None,
            "eslabones_afectados": [],
        }

    mod = _deep_copy_chain(chain)
    idx = min(eslabón, len(mod) - 1)

    original_prev = mod[idx]["prev_hash"]
    mod[idx]["prev_hash"] = "a" * 64   # hash falso

    return {
        "ataque"      : "Cortar Cadena (prev_hash)",
        "owasp"       : "A08 – Software or Data Integrity Failures",
        "descripcion" : (
            f"Se modificó el prev_hash del eslabón #{idx} "
            f"('{original_prev[:16]}...' → 'aaaa...aaaa'). "
            f"Simula la inserción de un eslabón falso entre #{idx-1} y #{idx}. "
            f"ChainVer reportará CADENA CORTADA."
        ),
        "cadena_mod"  : mod,
        "doc_mod"     : None,
        "eslabones_afectados": [idx],
    }


# Catálogo de todos los ataques disponibles
ATAQUES = {
    "alterar_documento"    : ataque_alterar_documento,
    "falsificar_firmante"  : ataque_falsificar_firmante,
    "reescribir_hash"      : ataque_reescribir_hash,
    "backdating"           : ataque_backdating,
    "firma_incorrecta"     : ataque_firma_llave_incorrecta,
    "cortar_cadena"        : ataque_cortar_cadena,
}

ATAQUES_INFO = {
    "alterar_documento"   : ("Alterar Documento",           "A08"),
    "falsificar_firmante" : ("Falsificar Firmante",          "A07"),
    "reescribir_hash"     : ("Reescribir Hash del Doc",      "A08"),
    "backdating"          : ("Backdating (timestamp)",        "A04"),
    "firma_incorrecta"    : ("Firma con Llave Incorrecta",   "A04/A07"),
    "cortar_cadena"       : ("Cortar Cadena (prev_hash)",    "A08"),
}