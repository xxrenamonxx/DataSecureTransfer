
import json
import hashlib

from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# Directorios de la aplicación
from src.config import rutas


BASE_DIR = rutas.BASE_DIR
KEYS_DIR = rutas.KEYS_DIR
TRANSFER_DIR = rutas.TRANSFER_DIR

# Archivos de transferencia
DOCUMENTO_CIFRADO = TRANSFER_DIR / "documento.enc"
LLAVE_CIFRADA = TRANSFER_DIR / "llave.enc"
METADATOS = TRANSFER_DIR / "metadatos.json"

MANIFIESTO = TRANSFER_DIR / "manifiesto.json"
FIRMA = TRANSFER_DIR / "firma.bin"


def calcular_sha256(datos: bytes) -> str:
    """Calcula el hash SHA-256 de los datos."""
    return hashlib.sha256(datos).hexdigest()


def serializar_manifiesto(manifiesto: dict) -> bytes:
    """
    Genera una representación JSON canónica.
    Se utiliza exactamente la misma representación
    para firmar y verificar el manifiesto.
    """
    return json.dumps(
        manifiesto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def cargar_llave_privada_usuario_a(contrasena=None):
    """Carga la llave privada de Usuario A."""

    ruta = KEYS_DIR / "usuario_A" / "private_key.pem"

    if not ruta.is_file():
        raise FileNotFoundError(
            "No se encontró la llave privada de Usuario A."
        )

    if contrasena is None:
        contrasena = getpass(
            "Contraseña de la llave privada de Usuario A: "
        )

    llave = serialization.load_pem_private_key(
        ruta.read_bytes(),
        password=contrasena.encode("utf-8")
    )

    if not isinstance(llave, rsa.RSAPrivateKey):
        raise TypeError("La llave de Usuario A no es RSA.")

    if llave.key_size != 3072:
        raise ValueError("Se esperaba una llave RSA de 3072 bits.")

    return llave


def firmar_transferencia(contrasena=None):
    """Construye y firma el manifiesto de transferencia."""

    # Comprobar que existen los archivos necesarios
    for archivo in (
        DOCUMENTO_CIFRADO,
        LLAVE_CIFRADA,
        METADATOS
    ):
        if not archivo.is_file():
            raise FileNotFoundError(
                f"No se encontró el archivo: {archivo.name}"
            )

    # Evitar sobrescribir una firma anterior
    if MANIFIESTO.exists() or FIRMA.exists():
        raise FileExistsError(
            "Ya existe un manifiesto o una firma. "
            "Respalda la transferencia anterior antes de continuar."
        )

    # Leer metadatos
    metadatos = json.loads(
        METADATOS.read_text(encoding="utf-8")
    )

    # Calcular hashes de los archivos transferidos
    datos_documento = DOCUMENTO_CIFRADO.read_bytes()
    datos_llave = LLAVE_CIFRADA.read_bytes()

    hash_documento = calcular_sha256(datos_documento)
    hash_llave = calcular_sha256(datos_llave)

    # Comprobar coherencia con los metadatos del cifrado
    if metadatos.get("hash_cifrado") != hash_documento:
        raise ValueError(
            "El hash del documento cifrado no coincide con los metadatos."
        )

    # Construir manifiesto
    manifiesto = {
        "version": "1.0",
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "emisor": "usuario_A",
        "receptor": "usuario_B",
        "algoritmo_firma": "RSA-PSS-SHA256",
        "algoritmo_hash": "SHA-256",
        "archivos": {
            "documento_cifrado": {
                "nombre": DOCUMENTO_CIFRADO.name,
                "sha256": hash_documento
            },
            "llave_cifrada": {
                "nombre": LLAVE_CIFRADA.name,
                "sha256": hash_llave
            }
        },
        "metadatos_documento": metadatos
    }

    # Representación canónica del manifiesto
    contenido_firmado = serializar_manifiesto(manifiesto)

    # Cargar llave privada de Usuario A
    llave_privada = cargar_llave_privada_usuario_a(contrasena)

    # Generar firma digital RSA-PSS
    firma = llave_privada.sign(
        contenido_firmado,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Guardar manifiesto legible
    MANIFIESTO.write_text(
        json.dumps(
            manifiesto,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    # Guardar firma binaria
    FIRMA.write_bytes(firma)

    print("\nTransferencia firmada correctamente.")
    print(f"Manifiesto: {MANIFIESTO}")
    print(f"Firma digital: {FIRMA}")
    print(f"Tamaño de firma: {len(firma)} bytes")
    print(f"SHA-256 documento: {hash_documento}")
    print(f"SHA-256 llave: {hash_llave}")


def main():
    print("===================================")
    print("       DATASECURE TRANSFER")
    print("          FIRMA DIGITAL")
    print("===================================")

    try:
        firmar_transferencia()

    except Exception as error:
        print(
            f"\nError durante la firma: "
            f"{type(error).__name__}: {error}"
        )


if __name__ == "__main__":
    main()
