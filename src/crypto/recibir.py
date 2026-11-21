import json
import hashlib
import hmac
import re

from pathlib import Path
from getpass import getpass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from src.crypto import huellas

# Directorios de la aplicación
from src.config import rutas


BASE_DIR = rutas.BASE_DIR
KEYS_DIR = rutas.KEYS_DIR
TRANSFER_DIR = rutas.TRANSFER_DIR
RECEIVED_DIR = rutas.RECEIVED_DIR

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
    """Genera la representación canónica del manifiesto."""
    return json.dumps(
        manifiesto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def cargar_llave_publica_usuario_a():
    """Carga y verifica la llave pública confiable del emisor."""

    ruta = KEYS_DIR / "externas" / "usuario_A_public_key.pem"

    if not ruta.is_file():
        raise FileNotFoundError(
            "No se encontró la llave pública importada de Usuario A."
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

    if not huellas.verificar_huella("usuario_A", huella):
        raise ValueError(
            "La llave pública de Usuario A no coincide "
            "con la huella confiable registrada."
        )

    return llave


def cargar_llave_privada_usuario_b(contrasena=None):
    """Carga la llave privada de Usuario B."""

    ruta = KEYS_DIR / "usuario_B" / "private_key.pem"

    if not ruta.is_file():
        raise FileNotFoundError(
            "No se encontró la llave privada de Usuario B."
        )

    if contrasena is None:
        contrasena = getpass(
            "Contraseña de la llave privada de Usuario B: "
        )

    llave = serialization.load_pem_private_key(
        ruta.read_bytes(),
        password=contrasena.encode("utf-8")
    )

    if not isinstance(llave, rsa.RSAPrivateKey):
        raise TypeError("La llave privada no es RSA.")

    if llave.key_size != 3072:
        raise ValueError("Se esperaba una llave RSA de 3072 bits.")

    return llave


def verificar_firma() -> dict:
    """
    Verifica la firma digital y la integridad
    de los archivos de transferencia.
    """

    archivos = (
    DOCUMENTO_CIFRADO,
    LLAVE_CIFRADA,
    METADATOS,
    MANIFIESTO,
    FIRMA
)

    for archivo in archivos:
        if not archivo.is_file():
            raise FileNotFoundError(
                f"No se encontró el archivo: {archivo.name}"
            )

    manifiesto = json.loads(
        MANIFIESTO.read_text(encoding="utf-8")
    )

    firma = FIRMA.read_bytes()

    # Validar identidad lógica y algoritmos declarados
    if manifiesto.get("emisor") != "usuario_A":
        raise ValueError("El emisor no es válido.")

    if manifiesto.get("receptor") != "usuario_B":
        raise ValueError("El receptor no es válido.")

    if manifiesto.get("algoritmo_firma") != "RSA-PSS-SHA256":
        raise ValueError("Algoritmo de firma no reconocido.")

    if manifiesto.get("algoritmo_hash") != "SHA-256":
        raise ValueError("Algoritmo hash no reconocido.")

    # Cargar llave pública del emisor
    llave_publica = cargar_llave_publica_usuario_a()

    # Reconstruir contenido firmado
    contenido_firmado = serializar_manifiesto(manifiesto)

    try:
        llave_publica.verify(
            firma,
            contenido_firmado,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    except InvalidSignature:
        raise ValueError(
            "Firma inválida: el manifiesto fue alterado "
            "o no corresponde a la llave pública del emisor."
        )

    print("\nFirma digital: válida")

    # Calcular hashes de los archivos recibidos
    hash_documento = calcular_sha256(
        DOCUMENTO_CIFRADO.read_bytes()
    )

    hash_llave = calcular_sha256(
        LLAVE_CIFRADA.read_bytes()
    )

    archivos_manifiesto = manifiesto.get("archivos", {})

    hash_documento_firmado = (
        archivos_manifiesto.get(
            "documento_cifrado", {}
        ).get("sha256")
    )

    hash_llave_firmado = (
        archivos_manifiesto.get(
            "llave_cifrada", {}
        ).get("sha256")
    )

    if not isinstance(hash_documento_firmado, str):
        raise ValueError("Hash del documento ausente o inválido.")

    if not isinstance(hash_llave_firmado, str):
        raise ValueError("Hash de la llave ausente o inválido.")

    if not hmac.compare_digest(
        hash_documento,
        hash_documento_firmado
    ):
        raise ValueError("El documento cifrado fue modificado.")

    if not hmac.compare_digest(
        hash_llave,
        hash_llave_firmado
    ):
        raise ValueError("La llave AES protegida fue modificada.")

    print("Integridad de documento.enc: correcta")
    print("Integridad de llave.enc: correcta")

    # Validar metadatos incluidos en el manifiesto firmado
    metadatos = manifiesto.get("metadatos_documento")

    if not isinstance(metadatos, dict):
        raise ValueError("Los metadatos del manifiesto no son válidos.")

    try:
        metadatos_archivo = json.loads(
            METADATOS.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError(
            "El archivo metadatos.json está dañado o no es válido."
        ) from error

    if not isinstance(metadatos_archivo, dict):
        raise ValueError("El archivo metadatos.json no contiene un objeto válido.")

    if metadatos_archivo != metadatos:
        raise ValueError(
            "Los metadatos no coinciden con el manifiesto firmado."
        )

    if metadatos.get("hash_cifrado") != hash_documento:
        raise ValueError(
            "El hash del documento no coincide con los metadatos."
        )

    if metadatos.get("algoritmo_cifrado") != "AES-256-GCM":
        raise ValueError("Algoritmo de cifrado no reconocido.")

    if metadatos.get("algoritmo_proteccion_llave") != "RSA-OAEP-SHA256":
        raise ValueError("Algoritmo de protección de llave no reconocido.")

    print("Integridad de metadatos: correcta")

    return manifiesto


def descifrar_documento(
    manifiesto: dict,
    contrasena=None
) -> Path:
    """Recupera el documento utilizando las llaves de Usuario B."""

    metadatos = manifiesto["metadatos_documento"]

    # Recuperar nonce
    try:
        nonce = bytes.fromhex(metadatos["nonce"])
    except (ValueError, TypeError, KeyError):
        raise ValueError("El nonce de AES-GCM no es válido.")

    if len(nonce) != 12:
        raise ValueError("El nonce debe tener 12 bytes.")

    # Leer archivos cifrados
    datos_cifrados = DOCUMENTO_CIFRADO.read_bytes()
    llave_protegida = LLAVE_CIFRADA.read_bytes()

    # Cargar llave privada de Usuario B
    if contrasena is None:
        llave_privada = cargar_llave_privada_usuario_b()
    else:
        llave_privada = cargar_llave_privada_usuario_b(contrasena)

    # Recuperar llave AES mediante RSA-OAEP
    llave_aes = llave_privada.decrypt(
        llave_protegida,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    if len(llave_aes) != 32:
        raise ValueError("La llave AES recuperada no tiene 256 bits.")

    print("\nLlave AES recuperada correctamente.")

    # Descifrar documento mediante AES-256-GCM
    aesgcm = AESGCM(llave_aes)

    try:
        datos_originales = aesgcm.decrypt(
            nonce,
            datos_cifrados,
            None
        )

    except InvalidTag:
        raise ValueError(
            "Falló la autenticación AES-GCM. "
            "El documento o su etiqueta de autenticación "
            "fueron modificados."
        )

    print("Descifrado AES-256-GCM: correcto")

    # Comprobar hash del documento recuperado
    hash_recuperado = calcular_sha256(datos_originales)
    hash_original = metadatos.get("hash_original")

    if not isinstance(hash_original, str):
        raise ValueError("El hash original no está disponible.")

    if not hmac.compare_digest(hash_recuperado, hash_original):
        raise ValueError(
            "El hash del documento recuperado no coincide "
            "con el hash original firmado."
        )

    print("Verificación SHA-256 del documento: correcta")

    # Recuperar nombre original evitando rutas externas
    nombre_original = metadatos.get("nombre_original")

    if not isinstance(nombre_original, str):
        raise ValueError("El nombre original no es válido.")

    nombre_original = nombre_original.replace("\\", "/").split("/")[-1]

    if nombre_original in ("", ".", ".."):
        raise ValueError("El nombre del documento no es válido.")

    # Rechazar caracteres de control y caracteres no permitidos en Windows
    if re.search(r'[<>:"/\\|?*\x00-\x1f]', nombre_original):
        raise ValueError("El nombre del documento contiene caracteres no permitidos.")

    # Rechazar nombres reservados de Windows
    nombre_base = nombre_original.split(".")[0].upper()

    if nombre_base in {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10))
    }:
        raise ValueError("El nombre del documento está reservado en Windows.")

    # Rechazar nombres que terminan en espacio o punto
    if nombre_original.endswith((" ", ".")):
        raise ValueError("El nombre del documento no es válido.")

    # Crear directorio de recepción
    RECEIVED_DIR.mkdir(parents=True, exist_ok=True)

    # Guardar documento sin sobrescribir archivos existentes.
    nombre = Path(nombre_original)
    contador = 0
    archivo_creado = False

    while True:

        if contador == 0:
            nombre_destino = nombre_original
        else:
            nombre_destino = (
                f"{nombre.stem}_{contador}{nombre.suffix}"
            )

        ruta_salida = RECEIVED_DIR / nombre_destino

        try:
            with ruta_salida.open("xb") as archivo:
                archivo_creado = True
                archivo.write(datos_originales)

            break

        except FileExistsError:
            contador += 1
            continue

        except OSError:
            if archivo_creado:
                try:
                    ruta_salida.unlink(missing_ok=True)
                except OSError:
                    pass

            raise

    return ruta_salida



def main():
    print("===================================")
    print("       DATASECURE TRANSFER")
    print("       RECEPCIÓN DE DOCUMENTOS")
    print("===================================")

    try:
        # Primero verificar firma e integridad
        manifiesto = verificar_firma()

        print("\nPaquete autenticado correctamente.")

        # Después descifrar y recuperar documento
        ruta_recuperada = descifrar_documento(manifiesto)

        print("\n===================================")
        print("   DOCUMENTO RECUPERADO")
        print("===================================")
        print(f"Archivo: {ruta_recuperada.name}")
        print(f"Ubicación: {ruta_recuperada}")
        print("\nProceso finalizado correctamente.")

    except Exception as error:
        print(
            f"\nERROR: {type(error).__name__}: {error}"
        )
        print("No se pudo completar la recepción.")


if __name__ == "__main__":
    main()