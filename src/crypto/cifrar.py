
import json
import hashlib
import secrets

from pathlib import Path

from PySide6.QtWidgets import QApplication, QFileDialog

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from src.crypto import huellas

# Directorios de la aplicación
from src.config import rutas


BASE_DIR = rutas.BASE_DIR
KEYS_DIR = rutas.KEYS_DIR
TRANSFER_DIR = rutas.TRANSFER_DIR

# Parámetros criptográficos
AES_KEY_SIZE = 32       # 256 bits
NONCE_SIZE = 12         # 96 bits


def calcular_sha256(datos: bytes) -> str:
    """Calcula el hash SHA-256 de los datos."""
    return hashlib.sha256(datos).hexdigest()


def seleccionar_archivo() -> Path | None:
    """Abre el explorador de Windows para seleccionar un archivo."""

    app = QApplication.instance()

    if app is None:
        app = QApplication([])

    archivo, _ = QFileDialog.getOpenFileName(
        None,
        "Seleccionar documento para cifrar",
        "",
        "Todos los archivos (*.*)"
    )

    return Path(archivo) if archivo else None


def cargar_llave_publica_usuario_b():
    """Carga y verifica la llave pública confiable del receptor."""

    ruta = KEYS_DIR / "externas" / "usuario_B_public_key.pem"

    if not ruta.is_file():
        raise FileNotFoundError(
            "No se encontró la llave pública importada de Usuario B."
        )

    datos = ruta.read_bytes()

    llave = serialization.load_pem_public_key(datos)

    if not isinstance(llave, rsa.RSAPublicKey):
        raise TypeError("La llave pública no es RSA.")

    if llave.key_size != 3072:
        raise ValueError(
            "Se esperaba una llave RSA de 3072 bits."
        )

    huella = huellas.calcular_huella(datos)

    if not huellas.verificar_huella("usuario_B", huella):
        raise ValueError(
            "La llave pública de Usuario B no coincide "
            "con la huella confiable registrada."
        )

    return llave


def cifrar_documento(archivo: Path) -> None:
    """Cifra un documento y protege la llave AES para Usuario B."""

    if not archivo.is_file():
        raise FileNotFoundError("El archivo seleccionado no existe.")

    TRANSFER_DIR.mkdir(parents=True, exist_ok=True)

    # Leer documento original
    datos_originales = archivo.read_bytes()

    if not datos_originales:
        raise ValueError("El documento está vacío.")

    # Calcular hash del documento original
    hash_original = calcular_sha256(datos_originales)

    # Generar llave AES-256 y nonce aleatorio
    llave_aes = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(NONCE_SIZE)

    # Cifrar documento con AES-256-GCM
    aesgcm = AESGCM(llave_aes)
    datos_cifrados = aesgcm.encrypt(
        nonce,
        datos_originales,
        None
    )

    # Cargar llave pública del receptor
    llave_publica = cargar_llave_publica_usuario_b()

    # Proteger llave AES con RSA-OAEP
    llave_protegida = llave_publica.encrypt(
        llave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Rutas de salida
    ruta_cifrado = TRANSFER_DIR / "documento.enc"
    ruta_llave = TRANSFER_DIR / "llave.enc"
    ruta_metadatos = TRANSFER_DIR / "metadatos.json"

    # Evitar sobrescribir una transferencia anterior
    if any(ruta.exists() for ruta in (
        ruta_cifrado, ruta_llave, ruta_metadatos
    )):
        raise FileExistsError(
            "Ya existe una transferencia. "
            "Respalda o mueve los archivos anteriores antes de continuar."
        )

    # Guardar documento cifrado
    ruta_cifrado.write_bytes(datos_cifrados)

    # Guardar llave AES protegida
    ruta_llave.write_bytes(llave_protegida)

    # Crear metadatos
    metadatos = {
        "nombre_original": archivo.name,
        "algoritmo_cifrado": "AES-256-GCM",
        "algoritmo_proteccion_llave": "RSA-OAEP-SHA256",
        "algoritmo_hash": "SHA-256",
        "nonce": nonce.hex(),
        "hash_original": hash_original,
        "hash_cifrado": calcular_sha256(datos_cifrados)
    }

    ruta_metadatos.write_text(
        json.dumps(metadatos, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )

    print("\nDocumento cifrado correctamente.")
    print(f"Documento original: {archivo.name}")
    print(f"Documento cifrado: {ruta_cifrado}")
    print(f"Llave protegida: {ruta_llave}")
    print(f"Metadatos: {ruta_metadatos}")
    print(f"SHA-256 original: {hash_original}")


def main():
    print("===================================")
    print("       DATASECURE TRANSFER")
    print("          CIFRADO AES-256")
    print("===================================")

    archivo = seleccionar_archivo()

    if archivo is None:
        print("\nOperación cancelada.")
        return

    try:
        cifrar_documento(archivo)

    except Exception as error:
        print(f"\nError durante el cifrado: {error}")


if __name__ == "__main__":
    main()
