# Probar SOC Evidence Lab en Windows

Este paquete es una beta local para probar el laboratorio en Windows. No se conecta a Ubuntu ni necesita una cuenta de OpenRouter. Incluye escenarios y registros ficticios para practicar.

## Requisitos

- Windows 10 u 11.
- Python 3.12 instalado desde [python.org](https://www.python.org/downloads/windows/).
- Conexión a Internet la primera vez para instalar dos dependencias de Python.

No hace falta abrir PowerShell como administrador. No instales Sysmon para probar los escenarios incluidos.

## Iniciar

1. Descomprime toda la carpeta del ZIP en una ubicación normal, por ejemplo `Documentos`.
2. Abre la carpeta `soc-evidence-lab`.
3. Haz doble clic en `iniciar-soc-evidence-lab.bat`.
4. La primera vez se prepara el entorno y se instalan las dependencias. Puede tardar unos minutos.
5. Se abrirá el navegador en `http://127.0.0.1:18081/files.html`.

Si Windows pregunta si quieres permitir el acceso de Python a redes, el laboratorio solo necesita comunicarse consigo mismo en este equipo. El servidor está limitado a `127.0.0.1`.

## Probar sin registros propios

Usa **Cargar ejemplo** en la página de importación o abre **Empezar misión SOC**. Los ejemplos están marcados como ficticios y no requieren IA.

## Detenerlo

Cierra la ventana de consola titulada **SOC Evidence Lab**. Puedes volver a iniciarlo con el mismo archivo BAT; no reinstalará las dependencias.

## Privacidad y límites

- El caso importado se procesa localmente y permanece en la memoria del navegador. Al recargar la página, se vacía.
- La IA está desactivada si no configuras una clave. No introduzcas claves en archivos del paquete ni las compartas.
- Para probar IA, cada persona debe configurar su propia clave solo en el proceso local del servidor.
- No importes registros reales de trabajo sin autorización; pueden contener cuentas, rutas e IP sensibles.
- Esta beta es un laboratorio educativo, no un SIEM ni una herramienta de respuesta a incidentes.

Si algo falla, anota el mensaje de error y la versión de Windows y Python. No compartas claves ni logs sensibles al pedir ayuda.
