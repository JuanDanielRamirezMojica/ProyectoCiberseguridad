# 🔐 Firma Digital RSA — Cadena de Custodia Criptográfica

Implementación de firma digital usando **RSA + SHA-256** en Python, extendida hacia un sistema completo de **custodia criptográfica de documentos** con gestión de identidades, simulador de ataques y auditoría exportable.

Desarrollado como **Proyecto Final** de Ciberseguridad — Universidad Nacional de Colombia, Sede Bogotá.

Toma como punto de partida los programas `GenSig.java` / `VerSig.java` de la guía oficial de Oracle y los extiende significativamente en dos dimensiones: cadena de custodia tipo blockchain y materialización de vulnerabilidades OWASP Top 10 2025 en código funcional.

---

## ¿Qué hace el sistema?

Va más allá de firmar un documento. Permite:

- **Firmar** cualquier archivo con RSA + SHA-256
- **Verificar** que un documento no fue alterado tras su firma
- **Encadenar firmas** de múltiples firmantes en una cadena de custodia criptográficamente enlazada
- **Gestionar identidades** autorizadas con roles diferenciados
- **Simular ataques** controlados sobre copias de la cadena y demostrar que son detectados
- **Exportar reportes** de auditoría con hash de integridad propio
- **Visualizar** todo lo anterior desde una interfaz gráfica unificada de 6 pestañas

---

## ¿Qué es una firma digital?

Una firma digital **no cifra ni oculta** el documento. Garantiza dos propiedades:

- **Autenticidad** — el documento fue firmado por quien posee la llave privada
- **Integridad** — el documento no fue modificado después de ser firmado

Si alguien cambia aunque sea un espacio del documento, la verificación falla. La cadena de custodia extiende estas garantías al historial completo de firmas: cualquier modificación, inserción o retroceso temporal en cualquier punto de la cadena es detectable.

---

## ¿Cómo funciona por dentro?

### Firma simple (`GenSig.py` + `VerSig.py`)

**Al firmar:**
1. Se genera un par de llaves RSA de 2048 bits (pública y privada)
2. Se calcula el hash SHA-256 del documento — huella digital única del contenido
3. Se firma ese hash con la llave privada → ese resultado es la firma
4. La firma se guarda en `signature.bin` y la llave pública en `public_key.pem`
5. El documento original **no se modifica**

**Al verificar:**
1. Se descifra la firma usando la llave pública → se obtiene el hash original
2. Se recalcula el hash SHA-256 del documento recibido
3. Si los hashes coinciden: `TRUE`; si no: `FALSE`

### Cadena de custodia (`ChainSig.py` + `ChainVer.py`)

Cada eslabón de la cadena contiene:

| Campo | Descripción |
|---|---|
| `index` | Número de eslabón |
| `signer` | Nombre del firmante |
| `timestamp` | Fecha y hora UTC (no repudio temporal) |
| `doc_hash` | SHA-256 del documento en ese momento |
| `prev_hash` | Hash del eslabón anterior (encadenamiento) |
| `block_hash` | SHA-256 del bloque completo (lo que se firma) |
| `signature` | Firma RSA del `block_hash` en base64 |
| `public_key` | Llave pública del firmante embebida en base64 |

El `block_hash` se calcula como `SHA-256(doc_hash | timestamp | prev_hash | signer)`. El primer eslabón usa 64 ceros como `prev_hash` (valor génesis). La cadena es **autónoma**: no requiere archivos externos para verificarse.

**ChainVer.py** ejecuta cuatro verificaciones por eslabón:
1. Integridad del documento (hash actual vs. registrado)
2. Continuidad de la cadena (`prev_hash` vs. `block_hash` anterior)
3. Consistencia del bloque (recalcula el `block_hash` y compara)
4. Validez de la firma RSA

---

## Archivos del proyecto

| Archivo | Descripción | OWASP relacionado |
|---|---|---|
| `GenSig.py` | Generación de llaves RSA y firma — CLI o módulo | — |
| `VerSig.py` | Verificación de firma — CLI o módulo | — |
| `ChainSig.py` | Firma encadenada con hash, timestamp y llave embebida | A08 |
| `ChainVer.py` | Verificación completa con diagnóstico por eslabón | A04, A08 |
| `identidades.py` | Directorio de firmantes autorizados con roles | A07, A01 |
| `simulador.py` | Ataques controlados sobre copias temporales | A04, A07, A08 |
| `reporte.py` | Auditoría exportable con hash de integridad propio | A09 |
| `app_firma.py` | Interfaz gráfica unificada (6 pestañas) | — |

---

## Requisitos

- Python 3.10 o superior (se usa `dict | None` como type hint)
- Librería `cryptography`

```bash
pip install cryptography
```

No requiere dependencias adicionales para la GUI — `tkinter` viene incluido con Python.

---

## Uso — CLI (línea de comandos)

### Firmar un documento

```bash
python GenSig.py data.txt
```

Genera `public_key.pem` y `signature.bin` en el directorio actual. Si ya existe `private_key.pem`, ofrece reutilizarla.

### Verificar una firma simple

```bash
python VerSig.py public_key.pem signature.bin data.txt
```
[✓] signature verifies: TRUE   → documento auténtico e íntegro
[✗] signature verifies: FALSE  → documento alterado o firma inválida

### Agregar un eslabón a la cadena de custodia

```bash
python ChainSig.py contrato.pdf --signer "Juan Ramírez"
python ChainSig.py contrato.pdf --signer "María López" --privkey private_Maria.pem
python ChainSig.py contrato.pdf --signer "Carlos Vera" --chain cadena_proyecto.json
```

### Verificar la cadena completa

```bash
python ChainVer.py contrato.pdf
python ChainVer.py contrato.pdf --chain cadena_proyecto.json --report verificacion.txt
```

### Gestionar identidades

```bash
python identidades.py --list
python identidades.py --add "Juan Ramírez" --rol redactor --pubkey public_key.pem
python identidades.py --revoke "Juan Ramírez"
```

Roles disponibles: `redactor`, `revisor`, `aprobador`, `auditor`.

### Generar reporte de auditoría

```bash
python reporte.py contrato.pdf --chain chain.json --out reporte_auditoria.txt
```

---

## Uso — GUI (interfaz gráfica)

```bash
python app_firma.py
```

La ventana tiene **6 pestañas**:

**FIRMAR** — firma cualquier archivo. Permite cargar una llave privada existente `.pem` o generar una nueva con opción de guardarla cifrada con contraseña.

**VERIFICAR** — carga los tres archivos requeridos (llave pública, firma, documento) y muestra el resultado con indicador visual verde/rojo.

**CADENA** — agrega firmantes a la cadena de custodia. Incluye selector explícito de llave privada (cargar existente o generar nueva) y selector de cadena (cargar existente o crear nueva), con indicadores de estado en tiempo real para ambos.

**HISTORIAL** — línea de tiempo vertical del documento con métricas agregadas, colores por firmante y acordeón de detalle. Si el hash del documento cambia entre eslabones consecutivos, lo señala con alerta visual.

**IDENTIDADES** — directorio de firmantes autorizados con tabla de estado, registro por rol y revocación con trazabilidad histórica.

**SIMULADOR** — ejecuta los seis ataques implementados sobre copias temporales. Presenta el diagnóstico exacto de ChainVer por eslabón tras cada ataque.

---

## Simulador de ataques

Todos los ataques operan sobre copias temporales — los archivos originales **nunca se modifican**.

| Ataque | Qué hace | OWASP | Diagnóstico esperado |
|---|---|---|---|
| `alterar_documento` | Modifica 1 byte del archivo con XOR | A08 | `DOCUMENTO ALTERADO` en todos los eslabones |
| `falsificar_firmante` | Reemplaza el campo `signer` en el JSON | A07 | `BLOQUE MANIPULADO` + `FIRMA RSA INVÁLIDA` |
| `reescribir_hash` | Sustituye el `doc_hash` en el JSON | A08 | `BLOQUE MANIPULADO` |
| `backdating` | Retrocede el timestamp un año | A04 | `POSIBLE BACKDATING` + `BLOQUE MANIPULADO` |
| `firma_incorrecta` | Reemplaza la firma con una de otra llave privada | A04 / A07 | `FIRMA RSA INVÁLIDA` |
| `cortar_cadena` | Altera el `prev_hash` de un eslabón | A08 | `CADENA CORTADA` en cascada |

En los seis casos el verificador detecta el ataque. Ninguno lo elude.

---

## Relación con OWASP Top 10 2025

| Categoría | Componente que la aborda |
|---|---|
| A01 — Broken Access Control | `identidades.py`: la revocación conserva historial en lugar de borrar la entrada |
| A04 — Cryptographic Failures | `ChainSig.py`: timestamp firmado dentro del bloque; `ChainVer.py`: detección de backdating |
| A07 — Authentication Failures | `identidades.py`: verificación criptográfica de identidad, no solo por nombre |
| A08 — Software or Data Integrity Failures | `ChainVer.py`: cuatro verificaciones independientes por eslabón |
| A09 — Security Logging & Alerting Failures | `reporte.py`: auditoría exportable con hash de integridad propio |

```mermaid
flowchart TD

A[Documento] --> B[GenSig]
K[Llave Privada] --> B

B --> C[signature.bin]
B --> D[public_key.pem]

A --> E[ChainSig x N Firmantes]

E --> F[chain.json<br/>Eslabones Encadenados]

F --> G[ChainVer]
F --> H[Identidades]
F --> I[Reporte]

G --> J[Diagnóstico por Eslabón]
H --> L[Verificación de Identidad]
I --> M[Auditoría Exportable]

L --> N[Simulador de Ataques]
```


## Preguntas frecuentes

**¿El documento se modifica al firmarlo?**
No. El documento original queda intacto siempre. La firma vive en `signature.bin` o dentro de `chain.json`, según el modo usado.

**¿Qué le mando a otra persona para que verifique una firma simple?**
Los tres archivos: `documento` + `public_key.pem` + `signature.bin`.

**¿Y para verificar una cadena completa?**
El documento original y el archivo `chain.json`. La cadena es autónoma: tiene las llaves públicas de todos los firmantes embebidas.

**¿El mismo documento firmado dos veces produce la misma firma?**
No. RSA-PSS usa un salt aleatorio, por lo que cada firma es distinta aunque el documento y la llave sean idénticos. Las dos son igualmente válidas.

**¿Puedo firmar cualquier tipo de archivo?**
Sí — PDF, imagen, ejecutable, lo que sea. El sistema trabaja en bytes.

```bash
python GenSig.py contrato.pdf
python ChainSig.py planos.dwg --signer "Arq. Gómez"
```

**¿Qué pasa si alguien agrega un eslabón falso al final de la cadena?**
Puede hacerlo técnicamente, pero ChainVer detectará que la llave pública usada no está registrada en el directorio de identidades si este módulo está activo. El eslabón falso también quedará evidenciado en el reporte de auditoría.

**¿Por qué la firma pesa exactamente 256 bytes?**
Porque usamos RSA de 2048 bits, y 2048 ÷ 8 = 256 bytes. El tamaño depende del tamaño de la llave, no del documento.

**¿Qué diferencia hay entre `block_hash` y `doc_hash`?**
`doc_hash` es el SHA-256 del archivo en ese momento. `block_hash` es el SHA-256 del bloque completo —incluyendo firmante, timestamp y eslabón anterior— y es lo que se firma con RSA. Esto permite detectar tanto alteraciones del documento como manipulaciones del registro de custodia.

---

## Limitaciones conocidas

**Sin certificados digitales.** El sistema no incluye autoridades certificadoras (CA). Si alguien genera su propio par de llaves y lo registra en `identidades.json` con el nombre de otro, el sistema lo detectará solo si el directorio de identidades es controlado por un administrador confiable. En sistemas de producción esto se resuelve con PKI y certificados X.509.

**Timestamps sin fuente externa de tiempo.** Los timestamps son generados localmente en UTC. Un atacante con acceso al sistema operativo podría alterar el reloj antes de firmar. En despliegues críticos se recomienda usar un servicio de sellado temporal (TSA, RFC 3161).

**`chain.json` no cifrado.** El archivo de cadena es JSON en texto plano. Cualquiera con acceso al sistema de archivos puede leerlo. La protección contra lectura no autorizada debe gestionarse a nivel de permisos del sistema operativo o cifrado del volumen.

---

## Versiones

| Versión | Descripción |
|---|---|
| `v1.0` — CLI | `GenSig.py` + `VerSig.py`: firma y verificación por línea de comandos |
| `v2.0` — GUI | Se agrega `app_firma.py`. Los módulos CLI se refactorizan para ser importables sin romper su uso desde terminal |
| `v3.0` — Proyecto | Se agregan `ChainSig.py`, `ChainVer.py`, `identidades.py`, `simulador.py` y `reporte.py`. La GUI se extiende a 6 pestañas. Se integran las categorías A01, A04, A07, A08 y A09 del OWASP Top 10 2025 |

---

## Equivalencias con Java (guía Oracle)

| Java | Python |
|---|---|
| `KeyPairGenerator.getInstance("DSA")` | `rsa.generate_private_key()` |
| `Signature.getInstance("SHA1withDSA")` | RSA-PSS con SHA-256 (más moderno) |
| `X509EncodedKeySpec` | `PublicFormat.SubjectPublicKeyInfo` (mismo estándar X.509) |
| `sig.sign()` | `private_key.sign()` |
| `sig.verify()` | `public_key.verify()` |

> Se usó RSA en lugar de DSA y SHA-256 en lugar de SHA-1 por ser los estándares actuales recomendados. El concepto y el flujo son idénticos a los descritos en la guía de Oracle.