import sys
import json
import hashlib
import shutil
import tempfile
import ctypes

from src.config import rutas
from pathlib import Path
from datetime import datetime
from src.crypto import generar_llaves
from src.crypto import huellas
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from PySide6.QtGui import QDesktopServices, QIcon, QPixmap



from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QDialog, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStackedWidget, QMessageBox, QFileDialog,
    QInputDialog, QLineEdit,QTableWidget, QTableWidgetItem, QHeaderView, QScrollArea
)
from PySide6.QtCore import Qt, QUrl

from src.crypto import cifrar
from src.crypto import auditoria

VERSION = "1.1.0"

class TutorialInicial(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.setWindowTitle("Asistente de configuración inicial")
        self.setMinimumSize(650, 420)
        self.setModal(True)

        self.paso_actual = 0

        self.pasos = [
            (
                "Bienvenido a DataSecure Transfer",
                "Este asistente te guiará en la configuración inicial "
                "del sistema y en el procedimiento de transferencia "
                "segura de documentos."
            ),
            (
                "1. Generación de llaves",
                "Genera los pares de llaves RSA-3072 de Usuario A "
                "(emisor) y Usuario B (receptor). Cada llave privada "
                "debe protegerse con una contraseña segura de al menos "
                "12 caracteres."
            ),
            (
                "2. Intercambio de llaves públicas",
                "Exporta las llaves públicas e intercámbialas con el "
                "otro usuario. Nunca compartas las llaves privadas "
                "ni sus contraseñas."
            ),
            (
                "3. Verificación de huellas",
                "Compara las huellas SHA-256 de las llaves públicas "
                "mediante un canal independiente y confiable. "
                "Registra únicamente las huellas que hayas verificado."
            ),
            (
                "4. Envío de documentos",
                "Selecciona el documento que deseas enviar. El sistema "
                "lo cifra mediante AES-256-GCM, protege la llave "
                "simétrica con RSA-OAEP y genera una firma digital "
                "RSA-PSS."
            ),
            (
                "5. Recepción de documentos",
                "El destinatario debe disponer del paquete completo. "
                "El sistema verifica la firma y la integridad antes "
                "de permitir la recuperación del documento."
            ),
            (
                "6. Auditoría y finalización",
                "Consulta el apartado Auditoría para revisar las "
                "operaciones registradas. La configuración inicial "
                "estará lista cuando ambos usuarios tengan sus llaves "
                "y se hayan verificado las llaves públicas necesarias."
            )
        ]

        layout = QVBoxLayout(self)

        self.etiqueta_progreso = QLabel()
        self.etiqueta_progreso.setStyleSheet(
            "font-size: 12px; color: gray;"
        )

        self.titulo_paso = QLabel()
        self.titulo_paso.setStyleSheet(
            "font-size: 22px; font-weight: bold;"
        )
        self.titulo_paso.setWordWrap(True)

        self.descripcion_paso = QLabel()
        self.descripcion_paso.setWordWrap(True)
        self.descripcion_paso.setStyleSheet(
            "font-size: 15px; padding: 10px;"
        )

        self.boton_anterior = QPushButton("Anterior")
        self.boton_siguiente = QPushButton("Siguiente")
        self.boton_omitir = QPushButton("Omitir tutorial")

        self.boton_anterior.clicked.connect(
            self.paso_anterior
        )

        self.boton_siguiente.clicked.connect(
            self.paso_siguiente
        )

        self.boton_omitir.clicked.connect(self.reject)

        botones = QHBoxLayout()
        botones.addWidget(self.boton_anterior)
        botones.addStretch()
        botones.addWidget(self.boton_omitir)
        botones.addWidget(self.boton_siguiente)

        layout.addWidget(self.etiqueta_progreso)
        layout.addWidget(self.titulo_paso)
        layout.addWidget(self.descripcion_paso)
        layout.addStretch()
        layout.addLayout(botones)

        self.actualizar_paso()

    def actualizar_paso(self):

        titulo, descripcion = self.pasos[self.paso_actual]

        self.etiqueta_progreso.setText(
            f"Paso {self.paso_actual + 1} de {len(self.pasos)}"
        )

        self.titulo_paso.setText(titulo)
        self.descripcion_paso.setText(descripcion)

        self.boton_anterior.setEnabled(
            self.paso_actual > 0
        )

        if self.paso_actual == len(self.pasos) - 1:
            self.boton_siguiente.setText("Finalizar")
        else:
            self.boton_siguiente.setText("Siguiente")

    def paso_anterior(self):

        if self.paso_actual > 0:
            self.paso_actual -= 1
            self.actualizar_paso()

    def paso_siguiente(self):

        if self.paso_actual < len(self.pasos) - 1:
            self.paso_actual += 1
            self.actualizar_paso()
        else:
            self.accept()

class DataSecureTransfer(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("DataSecure Transfer")

        ruta_recursos = Path(
            getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])
        )

        ruta_icono = ruta_recursos / "assets" / "datasecure_icon.ico"
        self.setWindowIcon(QIcon(str(ruta_icono)))

        self.setMinimumSize(900, 600)

        self.archivo_seleccionado = None

        self.configuracion = self.cargar_configuracion()

        self.crear_interfaz()

        if not self.configuracion.get("tutorial_mostrado", False):
            self.abrir_tutorial()

    def crear_interfaz(self):

        central = QWidget()
        self.setCentralWidget(central)

        layout_principal = QHBoxLayout(central)

        menu = QVBoxLayout()

        titulo = QLabel("DATASECURE\nTRANSFER")
        titulo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        titulo.setStyleSheet(
            "font-size: 20px; font-weight: bold; padding: 20px;"
        )

        menu.addWidget(titulo)

        self.contenido = QStackedWidget()

        opciones = [
            ("Inicio", self.crear_inicio),
            ("Gestión de llaves", self.crear_llaves),
            ("Enviar documento", self.crear_envio),
            ("Recibir documento", self.crear_recepcion),
            ("Auditoría", self.crear_auditoria),
            ("Ayuda", self.crear_ayuda),
            ("Acerca de", self.crear_acerca_de),
        ]

        for nombre, funcion in opciones:
            boton = QPushButton(nombre)
            boton.setMinimumHeight(45)
            boton.clicked.connect(
                lambda checked=False, f=funcion: self.mostrar_pagina(f)
            )
            menu.addWidget(boton)

        menu.addStretch()

        layout_principal.addLayout(menu, 1)
        layout_principal.addWidget(self.contenido, 4)

        self.paginas = {}

        for nombre, funcion in opciones:
            pagina = funcion()
            self.paginas[funcion] = pagina
            self.contenido.addWidget(pagina)

        self.mostrar_pagina(self.crear_inicio)

    def mostrar_pagina(self, funcion):
        self.contenido.setCurrentWidget(self.paginas[funcion])

    def crear_pagina_base(self, titulo, descripcion):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel(titulo)
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        texto = QLabel(descripcion)
        texto.setWordWrap(True)
        texto.setStyleSheet("font-size: 14px;")

        layout.addWidget(encabezado)
        layout.addWidget(texto)
        layout.addStretch()

        return pagina

    def crear_inicio(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Bienvenido a DataSecure Transfer")
        titulo.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )
        titulo.setAlignment(Qt.AlignCenter)

        layout.addWidget(titulo)

        descripcion = QLabel(
            "Sistema de transferencia segura de documentos "
            "mediante cifrado AES-256-GCM, protección RSA-3072 "
            "y firmas digitales RSA-PSS."
        )
        descripcion.setWordWrap(True)
        descripcion.setAlignment(Qt.AlignCenter)
        descripcion.setStyleSheet("font-size: 14px;")

        ruta_recursos = Path(
            getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])
        )

        ruta_imagen = ruta_recursos / "assets" / "datasecure_inicio.jpg"

        imagen = QLabel()
        imagen.setAlignment(Qt.AlignCenter)

        pixmap = QPixmap(str(ruta_imagen))

        if not pixmap.isNull():
            imagen.setPixmap(
                pixmap.scaled(
                    680,
                    340,
                    Qt.KeepAspectRatio,
                    Qt.SmoothTransformation
                )
            )
        else:
            imagen.setText("No se pudo cargar la imagen de bienvenida.")

        layout.addWidget(imagen)

        layout.addWidget(descripcion)
        layout.addStretch()

        return pagina


    def crear_acerca_de(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Acerca de DataSecure Transfer")
        titulo.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )
        layout.addWidget(titulo)

        self.boton_tutorial = QPushButton(
            "Iniciar tutorial de configuración"
        )

        self.boton_tutorial.clicked.connect(
            self.abrir_tutorial
        )

        layout.addWidget(self.boton_tutorial)

        descripcion = QLabel(
            "<b>Proyecto:</b><br>"
            "Diseño de un Sistema Seguro de Transferencia y "
            "Almacenamiento de Información.<br><br>"

            "<b>Descripción:</b><br>"
            "DataSecure Transfer es una aplicación de escritorio "
            "desarrollada en Python que permite proteger documentos "
            "mediante cifrado, firmas digitales y mecanismos de "
            "verificación de integridad y autenticidad. Facilita "
            "el envío y recepción segura de archivos entre usuarios.<br><br>"

            "<b>Materia:</b> Cifrado de Datos<br>"
            "<b>Profesor:</b> Eduardo Daniel Muñoz Hernández<br>"
            "<b>Periodo:</b> 11 al 29 de noviembre de 2026<br><br>"

            "<b>Tecnologías y algoritmos:</b><br>"
            "Python · PySide6 · Cryptography<br>"
            "AES-256-GCM · RSA-3072 · RSA-OAEP · "
            "RSA-PSS · SHA-256<br><br>"

            "<b>Información del proyecto:</b><br>"
            "<b>Versión:</b> " + VERSION + "<br>"
            "<b>Integrantes:</b><br>"
            "César Hernández Rosas<br>"
            "Jair Emmanuel Lua Jiménez<br>"
            "Carlos Isaac Avelar Enríquez<br><br>"
            "Copyright © 2026 · Todos los derechos reservados."
        )

        descripcion.setWordWrap(True)
        descripcion.setTextFormat(Qt.TextFormat.RichText)
        descripcion.setStyleSheet(
            "font-size: 14px; padding: 10px;"
        )

        layout.addWidget(descripcion)
        layout.addStretch()

        return pagina


    def crear_guia_uso(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Guía de uso")
        titulo.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )
        layout.addWidget(titulo)

        contenido = QLabel(
            "<b>1. Preparación de llaves criptográficas</b><br>"
            "Ingrese a Gestión de llaves y genere los pares de "
            "llaves de Usuario A y Usuario B. Establezca una "
            "contraseña segura para proteger cada llave privada.<br><br>"

            "<b>2. Intercambio y verificación de llaves públicas</b><br>"
            "Exporte las llaves públicas de los usuarios e impórtelas "
            "en el equipo correspondiente. Compare sus huellas "
            "digitales SHA-256 mediante un canal independiente "
            "y registre las huellas confiables.<br><br>"

            "<b>3. Envío de documentos</b><br>"
            "Seleccione la opción Enviar documento, elija el archivo "
            "que desea proteger e inicie el proceso. Introduzca la "
            "contraseña de Usuario A cuando se solicite. El sistema "
            "cifrará el documento y generará su firma digital.<br><br>"

            "<b>4. Transferencia del paquete</b><br>"
            "Comparta el paquete generado con el destinatario por "
            "un medio de transferencia de archivos. No comparta "
            "las llaves privadas ni sus contraseñas.<br><br>"

            "<b>5. Recepción de documentos</b><br>"
            "En el equipo destinatario, coloque el paquete de "
            "transferencia en la ubicación correspondiente. Ingrese "
            "a Recibir documento y ejecute la verificación. Si la "
            "firma y la integridad son correctas, introduzca la "
            "contraseña de Usuario B para recuperar el documento.<br><br>"

            "<b>6. Consulta de auditoría</b><br>"
            "Ingrese a Auditoría para consultar el historial de "
            "operaciones, sus fechas, usuarios y resultados.<br><br>"

            "<b>Recomendaciones de seguridad</b><br>"
            "• Utilice contraseñas seguras y diferentes.<br>"
            "• Mantenga protegidas las llaves privadas.<br>"
            "• Verifique las huellas públicas por un canal confiable.<br>"
            "• No utilice paquetes cuya firma o integridad hayan fallado.<br>"
            "• Conserve respaldos seguros de las llaves."
        )

        contenido.setWordWrap(True)
        contenido.setTextFormat(Qt.TextFormat.RichText)
        contenido.setStyleSheet(
            "font-size: 14px; padding: 10px;"
        )

        area_desplazable = QScrollArea()
        area_desplazable.setWidgetResizable(True)
        area_desplazable.setWidget(contenido)

        layout.addWidget(area_desplazable)

        return pagina


    def crear_ayuda(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Centro de ayuda")
        titulo.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )
        layout.addWidget(titulo)

        contenido = QLabel(
            "<b>¿No puedo generar mis llaves?</b><br>"
            "Verifique que no existan archivos de llaves previos "
            "para ese usuario. Utilice una contraseña de al menos "
            "12 caracteres y confirme que ambas contraseñas coincidan.<br><br>"

            "<b>¿No puedo importar una llave pública?</b><br>"
            "Compruebe que el archivo corresponda a una llave pública "
            "RSA válida de 3072 bits y que su huella SHA-256 coincida "
            "con la registrada como confiable.<br><br>"

            "<b>¿Qué sucede si la contraseña es incorrecta?</b><br>"
            "El sistema no podrá desbloquear la llave privada "
            "necesaria para realizar la operación. Verifique que "
            "está utilizando la contraseña del usuario correspondiente.<br><br>"

            "<b>¿Por qué falla la verificación de la firma?</b><br>"
            "Puede deberse a que el paquete fue modificado, la firma "
            "no corresponde al documento o se está utilizando una "
            "llave pública incorrecta. No continúe con la recepción "
            "si la verificación falla.<br><br>"

            "<b>¿Qué significa un error de integridad?</b><br>"
            "Significa que los datos recibidos no superaron las "
            "comprobaciones de autenticidad o integridad. No utilice "
            "el documento hasta investigar la causa.<br><br>"

            "<b>¿No se puede recuperar el documento?</b><br>"
            "Verifique que el paquete esté completo, que pertenezca "
            "al destinatario correcto y que la llave privada de "
            "Usuario B esté disponible.<br><br>"

            "<b>¿Dónde puedo consultar las operaciones realizadas?</b><br>"
            "Ingrese al apartado Auditoría para consultar los eventos "
            "registrados por el sistema.<br><br>"

            "<b>¿Necesita más información?</b><br>"
            "Consulte la Guía de uso para conocer el procedimiento "
            "completo o el apartado Documentación para revisar "
            "los aspectos técnicos y criptográficos del sistema."
        )

        contenido.setWordWrap(True)
        contenido.setTextFormat(Qt.TextFormat.RichText)
        contenido.setStyleSheet(
            "font-size: 14px; padding: 10px;"
        )

        area_desplazable = QScrollArea()
        area_desplazable.setWidgetResizable(True)
        area_desplazable.setWidget(contenido)

        layout.addWidget(area_desplazable)

        return pagina

    def cargar_configuracion(self):

        archivo = rutas.ARCHIVO_CONFIGURACION

        if not archivo.is_file():
            return {}

        try:
            with archivo.open("r", encoding="utf-8") as f:
                configuracion = json.load(f)

            if isinstance(configuracion, dict):
                return configuracion

            return {}

        except (OSError, json.JSONDecodeError):
            return {}

    def guardar_configuracion(self, configuracion):

        archivo = rutas.ARCHIVO_CONFIGURACION

        archivo.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporal = archivo.with_suffix(".tmp")

        with temporal.open("w", encoding="utf-8") as f:
            json.dump(
                configuracion,
                f,
                indent=4,
                ensure_ascii=False
            )

        temporal.replace(archivo)

    def abrir_tutorial(self):

        tutorial = TutorialInicial(self)
        resultado = tutorial.exec()

        self.configuracion["tutorial_mostrado"] = True

        if resultado == QDialog.DialogCode.Accepted:
            self.configuracion["tutorial_completado"] = True

            QMessageBox.information(
                self,
                "Tutorial finalizado",
                "Has terminado el tutorial de configuración inicial."
            )

        self.guardar_configuracion(self.configuracion)


    def crear_documentacion(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Documentación técnica")
        titulo.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )
        layout.addWidget(titulo)

        contenido = QLabel(
            "<b>1. Arquitectura del sistema</b><br>"
            "DataSecure Transfer está desarrollado en Python y "
            "utiliza PySide6 para su interfaz gráfica. Su arquitectura "
            "separa la interfaz de usuario de los módulos encargados "
            "de las operaciones criptográficas, la gestión de llaves "
            "y la auditoría.<br><br>"

            "<b>2. Cifrado simétrico: AES-256-GCM</b><br>"
            "Se utiliza para cifrar el contenido de los documentos "
            "mediante una llave de 256 bits. El modo GCM proporciona "
            "confidencialidad y autenticación de los datos cifrados.<br><br>"

            "<b>3. Protección de la llave: RSA-OAEP</b><br>"
            "La llave AES se protege mediante RSA de 3072 bits y "
            "el esquema OAEP con SHA-256, permitiendo que únicamente "
            "el destinatario autorizado pueda recuperarla mediante "
            "su llave privada.<br><br>"

            "<b>4. Firma digital: RSA-PSS</b><br>"
            "Se utiliza RSA-PSS con SHA-256 para generar y verificar "
            "firmas digitales, permitiendo comprobar la autenticidad "
            "del remitente y detectar modificaciones en los datos "
            "cubiertos por la firma.<br><br>"

            "<b>5. Función hash: SHA-256</b><br>"
            "Se utiliza para generar huellas digitales que permiten "
            "identificar llaves públicas y comprobar su correspondencia "
            "con los registros de confianza.<br><br>"

            "<b>6. Estructura del paquete de transferencia</b><br>"
            "El paquete de transferencia está compuesto por:<br>"
            "• documento.enc: documento cifrado.<br>"
            "• llave.enc: llave AES protegida.<br>"
            "• metadatos.json: información asociada al documento.<br>"
            "• manifiesto.json: información de la transferencia.<br>"
            "• firma.bin: firma digital del paquete.<br><br>"

            "<b>7. Gestión de llaves y confianza</b><br>"
            "El sistema administra pares de llaves públicas y privadas "
            "para los usuarios. Las llaves privadas se protegen mediante "
            "contraseña y las llaves públicas se verifican mediante "
            "huellas digitales registradas como confiables.<br><br>"

            "<b>8. Registro de auditoría</b><br>"
            "Las operaciones relevantes se registran para mantener "
            "un historial de eventos, usuarios, fechas, resultados "
            "y descripciones de las actividades realizadas.<br><br>"

            "<b>9. Consideraciones de seguridad</b><br>"
            "La seguridad del sistema depende del resguardo de las "
            "llaves privadas, la protección de las contraseñas, "
            "la verificación de las llaves públicas y la validación "
            "de las firmas antes de recuperar los documentos."
        )

        contenido.setWordWrap(True)
        contenido.setTextFormat(Qt.TextFormat.RichText)
        contenido.setStyleSheet(
            "font-size: 14px; padding: 10px;"
        )

        area_desplazable = QScrollArea()
        area_desplazable.setWidgetResizable(True)
        area_desplazable.setWidget(contenido)

        layout.addWidget(area_desplazable)

        return pagina


    def crear_envio(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel("Enviar documento")
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Selecciona un documento para cifrarlo y preparar "
            "su transferencia segura a Usuario B."
        )
        descripcion.setWordWrap(True)

        self.etiqueta_archivo = QLabel(
            "No se ha seleccionado ningún documento."
        )
        self.etiqueta_archivo.setWordWrap(True)

        boton_seleccionar = QPushButton("Seleccionar documento")
        boton_seleccionar.setMinimumHeight(40)
        boton_seleccionar.clicked.connect(
            self.seleccionar_documento
        )

        self.boton_cifrar = QPushButton("Cifrar documento")
        self.boton_cifrar.setMinimumHeight(45)
        self.boton_cifrar.setEnabled(False)
        self.boton_cifrar.clicked.connect(
            self.ejecutar_cifrado
        )

        layout.addWidget(encabezado)
        layout.addWidget(descripcion)
        layout.addSpacing(25)
        layout.addWidget(self.etiqueta_archivo)
        layout.addWidget(boton_seleccionar)
        layout.addSpacing(15)
        layout.addWidget(self.boton_cifrar)
        layout.addStretch()

        return pagina

    def seleccionar_documento(self):

        archivo, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar documento",
            "",
            "Todos los archivos (*.*)"
        )

        if archivo:
            self.archivo_seleccionado = Path(archivo)

            self.etiqueta_archivo.setText(
                f"Documento seleccionado:\n"
                f"{self.archivo_seleccionado}"
            )

            self.boton_cifrar.setEnabled(True)



    def respaldar_transferencia_existente(self):

        archivos = [
            "documento.enc",
            "llave.enc",
            "metadatos.json",
            "manifiesto.json",
            "firma.bin"
        ]

        directorio = rutas.TRANSFER_DIR

        existentes = [
            directorio / nombre
            for nombre in archivos
            if (directorio / nombre).is_file()
        ]

        if not existentes:
            return True

        respuesta = QMessageBox.question(
            self,
            "Transferencia anterior encontrada",
            "Ya existe una transferencia en el directorio.\n\n"
            "¿Deseas respaldarla antes de continuar?\n\n"
            "El respaldo se guardará en una subcarpeta "
            "old con fecha y hora.",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes
        )

        if respuesta != QMessageBox.StandardButton.Yes:
            return False

        try:
            directorio_old = directorio / "old"
            directorio_old.mkdir(
                parents=True,
                exist_ok=True
            )

            marca_tiempo = datetime.now().strftime(
                "%Y-%m-%d_%H-%M-%S"
            )

            respaldo = directorio_old / marca_tiempo

            contador = 1

            while respaldo.exists():
                respaldo = directorio_old / (
                    f"{marca_tiempo}_{contador:02d}"
                )
                contador += 1

            respaldo.mkdir(parents=True)

            # Copiar primero todos los archivos.
            for origen in existentes:
                shutil.copy2(
                    origen,
                    respaldo / origen.name
                )

            # Eliminar originales solamente después
            # de completar todas las copias.
            for origen in existentes:
                origen.unlink()

            QMessageBox.information(
                self,
                "Respaldo creado",
                "La transferencia anterior fue respaldada.\n\n"
                f"Ubicación:\n{respaldo}"
            )

            return True

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error al crear respaldo",
                "No fue posible respaldar la transferencia.\n\n"
                f"Error: {error}\n\n"
                "No se iniciará una nueva transferencia."
            )
            return False


    def ejecutar_cifrado(self):

        if self.archivo_seleccionado is None:
            return

        contrasena, aceptado = QInputDialog.getText(
            self,
            "Autenticación de Usuario A",
            "Introduce la contraseña de tu llave privada:",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        if not contrasena:
            QMessageBox.warning(
                self,
                "Contraseña requerida",
                "Debes introducir la contraseña de Usuario A."
            )
            return

        self.boton_cifrar.setEnabled(False)
        self.boton_cifrar.setEnabled(False)

        if not self.respaldar_transferencia_existente():
            self.boton_cifrar.setEnabled(True)
            return

        try:
            cifrar.cifrar_documento(self.archivo_seleccionado)

            from src.crypto import firmar
            from src.crypto import paquetes

            firmar.firmar_transferencia(contrasena)

            ruta_paquete = paquetes.crear_paquete()

            auditoria.registrar_evento(
                operacion="ENVIO",
                usuario="usuario_A",
                resultado="CORRECTO",
                descripcion=(
                    "Documento cifrado y transferencia "
                    "firmada correctamente."
                )
            )

            QMessageBox.information(
                self,
                "Transferencia exitosa",
                "El documento fue cifrado y firmado correctamente.\n\n"
                "También se generó el paquete ZIP:\n"
                f"{ruta_paquete.name}"
            )

            QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(rutas.TRANSFER_DIR))
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="ENVIO",
                usuario="usuario_A",
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error en la transferencia",
                f"Ocurrió un error:\n{error}"
            )

        finally:
            self.boton_cifrar.setEnabled(True)



    def crear_recepcion(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel("Recibir documento")
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Verifica la autenticidad de la transferencia y recupera "
            "el documento utilizando la llave privada de Usuario B."
        )
        descripcion.setWordWrap(True)

        informacion = QLabel(
            "PASO 1. Selecciona los cinco archivos que recibiste:\n\n"
            "• documento.enc\n"
            "• llave.enc\n"
            "• metadatos.json\n"
            "• manifiesto.json\n"
            "• firma.bin\n\n"
            "Los archivos se copiarán automáticamente a:\n"
            f"{rutas.TRANSFER_DIR}\n\n"
            "PASO 2. Una vez preparado el paquete, verifica la firma "
            "y recupera el documento.\n\n"
            "El documento recuperado se guardará en:\n"
            f"{rutas.RECEIVED_DIR}"
        )
        informacion.setWordWrap(True)

        self.boton_seleccionar = QPushButton(
            "Seleccionar archivos del paquete"
        )
        self.boton_seleccionar.setMinimumHeight(45)
        self.boton_seleccionar.clicked.connect(
            self.seleccionar_archivos_paquete
        )

        self.boton_recibir = QPushButton(
            "Verificar y recuperar documento"
        )
        self.boton_recibir.setMinimumHeight(45)
        self.boton_recibir.clicked.connect(
            self.ejecutar_recepcion
        )

        layout.addWidget(encabezado)
        layout.addSpacing(10)
        layout.addWidget(descripcion)
        layout.addSpacing(20)
        layout.addWidget(informacion)
        layout.addSpacing(15)
        layout.addWidget(self.boton_seleccionar)
        layout.addSpacing(10)
        layout.addWidget(self.boton_recibir)
        layout.addStretch()

        return pagina

    def seleccionar_archivos_paquete(self):

        archivos_requeridos = {
            "documento.enc",
            "llave.enc",
            "metadatos.json",
            "manifiesto.json",
            "firma.bin"
        }

        archivo, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar paquete de transferencia",
            str(Path.home() / "Downloads"),
            "Paquetes ZIP (*.zip);;Archivos individuales (*.*)"
        )

        if not archivo:
            return

        ruta_seleccionada = Path(archivo)
        directorio = rutas.TRANSFER_DIR

        try:
            # Modalidad 1: recibir un paquete ZIP.
            if ruta_seleccionada.suffix.lower() == ".zip":

                from src.crypto import paquetes

                # Extraer primero en una ubicación temporal.
                with tempfile.TemporaryDirectory(
                    prefix="datasecure_paquete_"
                ) as temporal:

                    directorio_temporal = Path(temporal)

                    paquetes.extraer_paquete(
                        ruta_seleccionada,
                        directorio_temporal
                    )

                    if not self.respaldar_transferencia_existente():
                        return

                    directorio.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    for nombre in archivos_requeridos:
                        shutil.copy2(
                            directorio_temporal / nombre,
                            directorio / nombre
                        )

                mensaje = (
                    "El paquete ZIP se extrajo y preparó correctamente."
                )

            # Modalidad 2: recibir los cinco archivos individuales.
            else:

                archivos, _ = QFileDialog.getOpenFileNames(
                    self,
                    "Seleccionar los cinco archivos de transferencia",
                    str(ruta_seleccionada.parent),
                    "Archivos del paquete (*.*)"
                )

                if not archivos:
                    return

                seleccionados = {}

                for archivo_individual in archivos:
                    ruta = Path(archivo_individual)

                    if ruta.name in archivos_requeridos:
                        if ruta.name in seleccionados:
                            QMessageBox.warning(
                                self,
                                "Archivo duplicado",
                                f"Seleccionaste más de una vez: {ruta.name}"
                            )
                            return

                        seleccionados[ruta.name] = ruta

                faltantes = archivos_requeridos - set(seleccionados)

                if faltantes:
                    QMessageBox.warning(
                        self,
                        "Paquete incompleto",
                        "Faltan los siguientes archivos:\n\n"
                        + "\n".join(sorted(faltantes))
                    )
                    return

                with tempfile.TemporaryDirectory(
                    prefix="datasecure_paquete_"
                ) as temporal:

                    directorio_temporal = Path(temporal)

                    for nombre, origen in seleccionados.items():

                        if not origen.is_file():
                            raise FileNotFoundError(
                                f"No se encontró el archivo: {origen}"
                            )

                        shutil.copy2(
                            origen,
                            directorio_temporal / nombre
                        )

                    if not self.respaldar_transferencia_existente():
                        return

                    directorio.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    for nombre in archivos_requeridos:
                        shutil.copy2(
                            directorio_temporal / nombre,
                            directorio / nombre
                        )

                mensaje = (
                    "Los cinco archivos individuales se copiaron correctamente."
                )

            QMessageBox.information(
                self,
                "Paquete preparado",
                f"{mensaje}\n\n"
                f"Ubicación:\n{directorio}\n\n"
                "Ya puedes verificar y recuperar el documento."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error al preparar el paquete",
                f"No fue posible preparar la transferencia:\n{error}"
            )



    def ejecutar_recepcion(self):

        from src.crypto import recibir

        self.boton_recibir.setEnabled(False)

        try:
            # Primera etapa: verificar firma e integridad
            manifiesto = recibir.verificar_firma()

            QMessageBox.information(
                self,
                "Verificación correcta",
                "La firma digital es válida.\n"
                "La integridad de los archivos fue comprobada.\n\n"
                "Ahora se solicitará la contraseña de Usuario B."
            )

            # Segunda etapa: solicitar contraseña
            contrasena, aceptado = QInputDialog.getText(
                self,
                "Autenticación de Usuario B",
                "Introduce la contraseña de la llave privada:",
                QLineEdit.EchoMode.Password
            )

            if not aceptado:
                auditoria.registrar_evento(
                    operacion="RECEPCION",
                    usuario="usuario_B",
                    resultado="CANCELADO",
                    descripcion="El usuario canceló la autenticación."
                )
                return

            if not contrasena:
                QMessageBox.warning(
                    self,
                    "Contraseña requerida",
                    "Debes introducir la contraseña de Usuario B."
                )
                return

            # Tercera etapa: descifrar y recuperar documento
            ruta_recuperada = recibir.descifrar_documento(
                manifiesto,
                contrasena
            )

            # Registrar recepción exitosa
            auditoria.registrar_evento(
                operacion="RECEPCION",
                usuario="usuario_B",
                resultado="CORRECTO",
                descripcion="Firma, integridad y descifrado verificados. Documento recuperado correctamente."
            )

            QMessageBox.information(
                self,
                "Documento recuperado",
                "La transferencia se recibió correctamente.\n\n"
                f"Documento: {ruta_recuperada.name}\n"
                f"Ubicación: {ruta_recuperada}\n\n"
                "Verificaciones:\n"
                "Firma digital: válida\n"
                "Integridad: correcta\n"
                "Descifrado AES-256-GCM: correcto\n"
                "Hash SHA-256: correcto"
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="RECEPCION",
                usuario="usuario_B",
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error durante la recepción",
                f"{type(error).__name__}: {error}"
            )

        finally:
            self.boton_recibir.setEnabled(True)


    def crear_llaves(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Gestión de llaves")
        titulo.setStyleSheet(
            "font-size: 22px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Administración de identidades criptográficas RSA."
        )

        layout.addWidget(titulo)
        layout.addWidget(descripcion)

        # Usuario A
        etiqueta_a = QLabel("Usuario A - Emisor")
        etiqueta_a.setStyleSheet("font-weight: bold;")

        self.estado_llaves_a = QLabel(
            self.obtener_estado_llaves("usuario_A")
        )

        self.huella_llaves_a = QLabel(
            "SHA-256: " + self.obtener_huella_publica("usuario_A")
        )
        self.huella_llaves_a.setWordWrap(True)

        self.boton_llaves_a = QPushButton(
            "Generar llaves de Usuario A"
        )

        self.boton_consultar_a = QPushButton(
            "Consultar llave pública de Usuario A"
        )
        self.boton_consultar_a.clicked.connect(
            lambda: self.consultar_llave_publica("usuario_A")
        )
        self.boton_llaves_a.clicked.connect(
            lambda: self.generar_llaves_usuario("usuario_A")
        )

        self.boton_copiar_a = QPushButton(
            "Copiar llave pública de Usuario A"
        )
        self.boton_copiar_a.clicked.connect(
            lambda: self.copiar_llave_publica("usuario_A")
        )

        self.boton_exportar_a = QPushButton(
            "Exportar llave pública de Usuario A"
        )
        self.boton_exportar_a.clicked.connect(
            lambda: self.exportar_llave_publica("usuario_A")
        )
        self.boton_registrar_huella_a = QPushButton(
            "Registrar huella confiable de Usuario A"
        )
        self.boton_registrar_huella_a.clicked.connect(
            lambda: self.registrar_huella_confiable("usuario_A")
        )

        self.boton_consultar_huella_a = QPushButton(
            "Consultar huella confiable de Usuario A"
        )
        self.boton_consultar_huella_a.clicked.connect(
            lambda: self.consultar_huella_confiable("usuario_A")
        )

        self.boton_importar_a = QPushButton(
            "Importar y verificar llave pública de Usuario A"
        )
        self.boton_importar_a.clicked.connect(
            lambda: self.importar_llave_publica("usuario_A")
        )

        layout.addWidget(etiqueta_a)
        layout.addWidget(self.estado_llaves_a)
        layout.addWidget(self.boton_llaves_a)
        layout.addWidget(self.huella_llaves_a)
        layout.addWidget(self.boton_consultar_a)
        layout.addWidget(self.boton_copiar_a)
        layout.addWidget(self.boton_exportar_a)
        layout.addWidget(self.boton_registrar_huella_a)
        layout.addWidget(self.boton_consultar_huella_a)
        layout.addWidget(self.boton_importar_a)

        # Usuario B
        etiqueta_b = QLabel("Usuario B - Receptor")
        etiqueta_b.setStyleSheet("font-weight: bold;")

        self.estado_llaves_b = QLabel(
            self.obtener_estado_llaves("usuario_B")
        )

        self.huella_llaves_b = QLabel(
            "SHA-256: " + self.obtener_huella_publica("usuario_B")
        )
        self.huella_llaves_b.setWordWrap(True)

        self.boton_llaves_b = QPushButton(
            "Generar llaves de Usuario B"
        )

        self.boton_consultar_b = QPushButton(
            "Consultar llave pública de Usuario B"
        )
        self.boton_consultar_b.clicked.connect(
            lambda: self.consultar_llave_publica("usuario_B")
        )

        self.boton_llaves_b.clicked.connect(
            lambda: self.generar_llaves_usuario("usuario_B")
        )

        self.boton_copiar_b = QPushButton(
            "Copiar llave pública de Usuario B"
        )
        self.boton_copiar_b.clicked.connect(
            lambda: self.copiar_llave_publica("usuario_B")
        )

        self.boton_exportar_b = QPushButton(
            "Exportar llave pública de Usuario B"
        )
        self.boton_exportar_b.clicked.connect(
            lambda: self.exportar_llave_publica("usuario_B")
        )

        self.boton_registrar_huella_b = QPushButton(
            "Registrar huella confiable de Usuario B"
        )
        self.boton_registrar_huella_b.clicked.connect(
            lambda: self.registrar_huella_confiable("usuario_B")
        )

        self.boton_consultar_huella_b = QPushButton(
            "Consultar huella confiable de Usuario B"
        )
        self.boton_consultar_huella_b.clicked.connect(
            lambda: self.consultar_huella_confiable("usuario_B")
        )

        self.boton_importar_b = QPushButton(
            "Importar y verificar llave pública de Usuario B"
        )
        self.boton_importar_b.clicked.connect(
            lambda: self.importar_llave_publica("usuario_B")
        )

        layout.addWidget(etiqueta_b)
        layout.addWidget(self.estado_llaves_b)
        layout.addWidget(self.boton_llaves_b)
        layout.addWidget(self.huella_llaves_b)
        layout.addWidget(self.boton_consultar_b)
        layout.addWidget(self.boton_copiar_b)
        layout.addWidget(self.boton_exportar_b)
        layout.addWidget(self.boton_registrar_huella_b)
        layout.addWidget(self.boton_consultar_huella_b)
        layout.addWidget(self.boton_importar_b)

        layout.addStretch()

        return pagina

    def generar_llaves_usuario(self, usuario):

        directorio = rutas.KEYS_DIR / usuario

        archivo_privada = directorio / "private_key.pem"
        archivo_publica = directorio / "public_key.pem"

        # Evitar generar llaves si ya existen
        if archivo_privada.exists() or archivo_publica.exists():
            QMessageBox.warning(
                self,
                "Llaves existentes",
                f"Ya existen archivos de llaves para {usuario}.\n\n"
                "No se generarán nuevas llaves para evitar "
                "perder la identidad criptográfica existente."
            )
            return

        # Solicitar contraseña
        contrasena, aceptado = QInputDialog.getText(
            self,
            f"Configuración de {usuario}",
            "Contraseña (mínimo 12 caracteres, "
            "mayúscula, minúscula, número y carácter especial):",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        try:
            generar_llaves.validar_contrasena(contrasena)

        except ValueError as error:
            QMessageBox.warning(
                self,
                "Contraseña no válida",
                str(error)
            )
            return

        # Confirmar contraseña
        confirmacion, aceptado = QInputDialog.getText(
            self,
            f"Confirmar contraseña de {usuario}",
            "Vuelve a introducir la contraseña:",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        if contrasena != confirmacion:
            QMessageBox.warning(
                self,
                "Contraseñas diferentes",
                "Las contraseñas no coinciden."
            )
            return

        try:
            generar_llaves.generar_par_llaves(
                usuario,
                contrasena
            )

            auditoria.registrar_evento(
                operacion="GENERACION_LLAVES",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "Se generó un par de llaves RSA de 3072 bits."
                )
            )

            if usuario == "usuario_A":
                etiqueta_estado = self.estado_llaves_a
                etiqueta_huella = self.huella_llaves_a
            else:
                etiqueta_estado = self.estado_llaves_b
                etiqueta_huella = self.huella_llaves_b

            etiqueta_estado.setText(
                self.obtener_estado_llaves(usuario)
            )

            etiqueta_huella.setText(
                "SHA-256: " + self.obtener_huella_publica(usuario)
            )

            QMessageBox.information(
                self,
                "Generación exitosa",
                f"Las llaves de {usuario} se generaron correctamente."
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="GENERACION_LLAVES",
                usuario=usuario,
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error al generar llaves",
                f"No fue posible generar las llaves:\n{error}"
            )

    def obtener_estado_llaves(self, usuario):
        directorio = rutas.KEYS_DIR / usuario

        privada = directorio / "private_key.pem"
        publica = directorio / "public_key.pem"

        if privada.is_file() and publica.is_file():
            return "Par de llaves disponible"

        if privada.is_file():
            return "Llave privada disponible; falta la pública"

        if publica.is_file():
            return "Llave pública disponible; falta la privada"

        return "Sin llaves configuradas"

    def obtener_huella_publica(self, usuario):
        ruta = (
            rutas.KEYS_DIR
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            return "No disponible"

        datos = ruta.read_bytes()

        huella = hashlib.sha256(datos).hexdigest()

        return ":".join(
            huella[i:i + 2].upper()
            for i in range(0, len(huella), 2)
        )


    def importar_llave_publica(self, usuario):

        archivo, _ = QFileDialog.getOpenFileName(
            self,
            f"Seleccionar llave pública de {usuario}",
            "",
            "Archivos PEM (*.pem);;Todos los archivos (*.*)"
        )

        if not archivo:
            return

        try:
            # Leer el archivo seleccionado
            ruta_origen = Path(archivo)
            datos = ruta_origen.read_bytes()

            # Validar que sea una llave pública RSA
            llave = serialization.load_pem_public_key(datos)

            if not isinstance(llave, rsa.RSAPublicKey):
                raise ValueError(
                    "El archivo no contiene una llave pública RSA."
                )

            if llave.key_size != 3072:
                raise ValueError(
                    f"Tamaño RSA no permitido: {llave.key_size} bits. "
                    "Se requieren 3072 bits."
                )

            # Calcular huella del archivo recibido
            huella_recibida = huellas.calcular_huella(datos)

            # Consultar huella confiable del propietario esperado
            registro = huellas.consultar_huella(usuario)

            if registro is None:
                QMessageBox.warning(
                    self,
                    "Sin huella confiable",
                    f"No existe una huella confiable registrada "
                    f"para {usuario}.\n\n"
                    "No es posible verificar la autenticidad "
                    "de esta llave."
                )
                return

            huella_confiable = registro.get("huella_sha256")

            # Comparar las huellas
            if huella_recibida != huella_confiable:

                auditoria.registrar_evento(
                    operacion="IMPORTACION_LLAVE_PUBLICA",
                    usuario=usuario,
                    resultado="NO COINCIDE",
                    descripcion=(
                        "La llave pública importada no coincide "
                        "con la huella confiable registrada."
                    )
                )

                QMessageBox.warning(
                    self,
                    "Verificación fallida",
                    f"La huella de la llave recibida no coincide "
                    f"con la registrada para {usuario}.\n\n"
                    f"Huella recibida:\n{huella_recibida}\n\n"
                    f"Huella confiable:\n{huella_confiable}\n\n"
                    "La llave no fue importada."
                )
                return

            # Guardar la llave verificada sin reemplazar originales
            directorio = rutas.KEYS_DIR / "externas"

            directorio.mkdir(parents=True, exist_ok=True)

            destino = directorio / f"{usuario}_public_key.pem"

            if destino.exists():
                QMessageBox.warning(
                    self,
                    "Archivo existente",
                    f"Ya existe una llave importada para {usuario}:\n"
                    f"{destino}\n\n"
                    "No se sobrescribió el archivo existente."
                )
                return

            destino.write_bytes(datos)

            auditoria.registrar_evento(
                operacion="IMPORTACION_LLAVE_PUBLICA",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "La llave pública RSA de 3072 bits fue "
                    "validada y su huella coincidió con "
                    "el registro confiable."
                )
            )

            QMessageBox.information(
                self,
                "Verificación exitosa",
                f"La llave pública de {usuario} fue verificada.\n\n"
                "Resultados:\n"
                "Formato: PEM válido\n"
                "Algoritmo: RSA\n"
                "Tamaño: 3072 bits\n"
                "Huella SHA-256: coincide\n\n"
                f"Archivo guardado en:\n{destino}"
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="IMPORTACION_LLAVE_PUBLICA",
                usuario=usuario,
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error de importación",
                f"No fue posible importar la llave:\n\n{error}"
            )

    def crear_auditoria(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Auditoría del sistema")
        titulo.setStyleSheet(
            "font-size: 22px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Historial de operaciones y resultados "
            "de las verificaciones criptográficas."
        )

        self.boton_actualizar_auditoria = QPushButton(
            "Actualizar registros"
        )
        self.boton_actualizar_auditoria.clicked.connect(
            self.cargar_auditoria
        )

        self.boton_exportar_auditoria = QPushButton(
            "Exportar registros de auditoría"
        )
        self.boton_exportar_auditoria.clicked.connect(
            self.exportar_auditoria
        )

        self.etiqueta_estado_auditoria = QLabel("")

        self.tabla_auditoria = QTableWidget()
        self.tabla_auditoria.setColumnCount(5)
        self.tabla_auditoria.setHorizontalHeaderLabels([
            "Fecha UTC",
            "Operación",
            "Usuario",
            "Resultado",
            "Descripción"
        ])

        self.tabla_auditoria.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.tabla_auditoria.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.tabla_auditoria.setAlternatingRowColors(True)

        encabezado = self.tabla_auditoria.horizontalHeader()
        encabezado.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        encabezado.setSectionResizeMode(
            4,
            QHeaderView.ResizeMode.Stretch
        )

        layout.addWidget(titulo)
        layout.addWidget(descripcion)
        layout.addWidget(self.boton_actualizar_auditoria)
        layout.addWidget(self.etiqueta_estado_auditoria)
        layout.addWidget(self.tabla_auditoria)
        layout.addWidget(self.boton_exportar_auditoria)

        self.cargar_auditoria()

        return pagina


    def registrar_huella_confiable(self, usuario):

        ruta = (
            rutas.KEYS_DIR
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        try:
            huella_actual = huellas.calcular_huella(
                ruta.read_bytes()
            )

            respuesta = QMessageBox.question(
                self,
                "Confirmar registro de confianza",
                f"Usuario: {usuario}\n\n"
                f"Huella SHA-256:\n{huella_actual}\n\n"
                "¿Ya verificaste esta huella mediante "
                "un canal independiente y confiable?\n\n"
                "Solo registra la huella si has confirmado "
                "que pertenece al usuario esperado.",
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )

            if respuesta != QMessageBox.StandardButton.Yes:
                return

            huellas.registrar_huella(
                usuario,
                huella_actual
            )

            auditoria.registrar_evento(
                operacion="REGISTRO_HUELLA_CONFIABLE",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "Se registró la huella SHA-256 de la "
                    "llave pública como confiable."
                )
            )

            QMessageBox.information(
                self,
                "Registro exitoso",
                f"La huella de {usuario} se registró "
                "correctamente como confiable."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error de registro",
                f"No fue posible registrar la huella:\n{error}"
            )


    def consultar_huella_confiable(self, usuario):

        try:
            registro = huellas.consultar_huella(usuario)

            if registro is None:
                QMessageBox.information(
                    self,
                    "Sin registro de confianza",
                    f"No existe una huella confiable registrada "
                    f"para {usuario}."
                )
                return

            huella = registro.get(
                "huella_sha256",
                "No disponible"
            )

            fecha = registro.get(
                "fecha_registro",
                "No disponible"
            )

            QMessageBox.information(
                self,
                f"Huella confiable de {usuario}",
                f"Usuario: {usuario}\n\n"
                f"Huella SHA-256:\n{huella}\n\n"
                f"Fecha de registro (UTC):\n{fecha}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error de consulta",
                f"No fue posible consultar la huella:\n{error}"
            )


    def exportar_auditoria(self):

        archivo_origen = rutas.ARCHIVO_AUDITORIA

        if not archivo_origen.is_file():
            QMessageBox.warning(
                self,
                "Auditoría no disponible",
                "Todavía no existe un archivo de auditoría para exportar."
            )
            return

        destino, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar registros de auditoría",
            str(Path.home() / "auditoria.jsonl"),
            "Archivos JSONL (*.jsonl);;Todos los archivos (*.*)"
        )

        if not destino:
            return

        archivo_destino = Path(destino)

        if archivo_destino.resolve() == archivo_origen.resolve():
            QMessageBox.warning(
                self,
                "Destino no válido",
                "No puedes seleccionar el archivo original como destino."
            )
            return

        if archivo_destino.exists():
            respuesta = QMessageBox.question(
                self,
                "Confirmar reemplazo",
                "El archivo seleccionado ya existe.\n\n"
                "¿Deseas reemplazarlo?",
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )

            if respuesta != QMessageBox.StandardButton.Yes:
                return

        try:
            shutil.copy2(
                archivo_origen,
                archivo_destino
            )

            QMessageBox.information(
                self,
                "Exportación correcta",
                "Los registros de auditoría se exportaron correctamente.\n\n"
                f"Ubicación:\n{archivo_destino}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error de exportación",
                f"No fue posible exportar la auditoría:\n{error}"
            )


    def cargar_auditoria(self):
        archivo = rutas.ARCHIVO_AUDITORIA

        self.tabla_auditoria.setRowCount(0)

        if not archivo.is_file():
            self.etiqueta_estado_auditoria.setText(
                "Todavía no existe un archivo de auditoría."
            )
            return

        registros = []

        try:
            with archivo.open("r", encoding="utf-8") as entrada:
                for numero, linea in enumerate(entrada, start=1):
                    if not linea.strip():
                        continue

                    try:
                        evento = json.loads(linea)
                        registros.append(evento)

                    except json.JSONDecodeError:
                        registros.append({
                            "fecha_utc": "Desconocida",
                            "operacion": "ERROR",
                            "usuario": "Sistema",
                            "resultado": "INVÁLIDO",
                            "descripcion": (
                                f"Registro {numero} con formato incorrecto."
                            )
                        })

            registros.reverse()

            self.tabla_auditoria.setRowCount(len(registros))

            for fila, evento in enumerate(registros):
                fecha = evento.get("fecha_utc", "")

                try:
                    fecha_local = datetime.fromisoformat(
                        fecha
                    ).astimezone().strftime("%d/%m/%Y %H:%M:%S")
                except (ValueError, TypeError):
                    fecha_local = fecha

                valores = [
                    fecha_local,
                    evento.get("operacion", ""),
                    evento.get("usuario", ""),
                    evento.get("resultado", ""),
                    evento.get("descripcion", "")
                ]

                for columna, valor in enumerate(valores):
                    elemento = QTableWidgetItem(str(valor))
                    self.tabla_auditoria.setItem(
                        fila,
                        columna,
                        elemento
                    )

            self.etiqueta_estado_auditoria.setText(
                f"Registros encontrados: {len(registros)}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error de auditoría",
                f"No se pudo leer el archivo:\n{error}"
            )

    def consultar_llave_publica(self, usuario):
        ruta = (
            rutas.KEYS_DIR
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        contenido = ruta.read_text(encoding="utf-8")

        QMessageBox.information(
            self,
            f"Llave pública de {usuario}",
            contenido
        )

    def copiar_llave_publica(self, usuario):
        ruta = rutas.KEYS_DIR / usuario / "public_key.pem"

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        contenido = ruta.read_text(encoding="utf-8")

        QApplication.clipboard().setText(contenido)

        QMessageBox.information(
            self,
            "Llave copiada",
            f"La llave pública de {usuario} se copió al portapapeles."
        )

    def exportar_llave_publica(self, usuario):
        ruta = rutas.KEYS_DIR / usuario / "public_key.pem"

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        destino, _ = QFileDialog.getSaveFileName(
            self,
            f"Exportar llave pública de {usuario}",
            f"{usuario}_public_key.pem",
            "Archivos PEM (*.pem);;Todos los archivos (*.*)"
        )

        if not destino:
            return

        try:
            Path(destino).write_bytes(ruta.read_bytes())

            QMessageBox.information(
                self,
                "Exportación exitosa",
                f"Llave pública exportada correctamente:\n{destino}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error de exportación",
                f"No fue posible exportar la llave:\n{error}"
            )


if __name__ == "__main__":

    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
        "DataSecureTransfer.Application.1.1.0"
    )

    app = QApplication(sys.argv)

    ruta_recursos = Path(
        getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])
    )

    ruta_icono = ruta_recursos / "assets" / "datasecure_icon.ico"

    app.setWindowIcon(QIcon(str(ruta_icono)))

    ventana = DataSecureTransfer()
    ventana.show()

    sys.exit(app.exec())
