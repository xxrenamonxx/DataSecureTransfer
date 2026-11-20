
from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


# Directorio raíz del proyecto
BASE_DIR = Path(__file__).resolve().parents[2]

# Directorio donde se almacenarán las llaves
KEYS_DIR = BASE_DIR / "keys"

# Parámetros RSA
KEY_SIZE = 3072
PUBLIC_EXPONENT = 65537


def generar_par_llaves(usuario: str, contrasena: str) -> None:
    """
    Genera un par de llaves RSA para un usuario.

    La llave privada se protege mediante una contraseña.
    La llave pública se almacena sin cifrar.
    """
    if not isinstance(contrasena, str) or len(contrasena) < 12:
        raise ValueError(
            "La contraseña debe tener al menos 12 caracteres."
        )

    if usuario not in ("usuario_A", "usuario_B"):
        raise ValueError("El identificador de usuario no es válido.")

    directorio_usuario = KEYS_DIR / usuario

    directorio_usuario.mkdir(parents=True, exist_ok=True)

    archivo_privada = directorio_usuario / "private_key.pem"
    archivo_publica = directorio_usuario / "public_key.pem"

    # Evitar sobrescribir llaves existentes
    if archivo_privada.exists() or archivo_publica.exists():
        raise FileExistsError(
            f"Ya existen llaves para {usuario}. "
            "No se sobrescribirán automáticamente."
        )

    # Generar llave privada RSA
    llave_privada = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE
    )

    # Obtener llave pública
    llave_publica = llave_privada.public_key()

    # Serializar llave privada con protección por contraseña
    privada_pem = llave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            contrasena.encode("utf-8")
        )
    )

    # Serializar llave pública
    publica_pem = llave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Guardar archivos y limpiar si ocurre un error
    try:
        archivo_privada.write_bytes(privada_pem)
        archivo_publica.write_bytes(publica_pem)

    except OSError:
        # Eliminar cualquier archivo creado durante el intento
        archivo_privada.unlink(missing_ok=True)
        archivo_publica.unlink(missing_ok=True)

        raise

    print(f"\nLlaves generadas correctamente para {usuario}.")
    print(f"Llave privada: {archivo_privada}")
    print(f"Llave pública: {archivo_publica}")


def main():
    print("===================================")
    print("  DATASECURE TRANSFER")
    print("  Generador de llaves RSA")
    print("===================================")

    for usuario in ("usuario_A", "usuario_B"):
        print(f"\nConfiguración de {usuario}")

        while True:
            contrasena = getpass("Introduce una contraseña: ")
            confirmacion = getpass("Confirma la contraseña: ")

            if len(contrasena) < 12:
                print("La contraseña debe tener al menos 12 caracteres.")
                continue

            if contrasena != confirmacion:
                print("Las contraseñas no coinciden.")
                continue

            break

        generar_par_llaves(usuario, contrasena)

    print("\nProceso finalizado.")


if __name__ == "__main__":
    main()
