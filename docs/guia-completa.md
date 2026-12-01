# SOC Evidence Lab

Laboratorio local para aprender a investigar registros sin confundir evidencia con suposición. Incluye un caso guiado de SSH y un panel oscuro para estudiar exportaciones de Windows y Linux.

## Ejecutar en Ubuntu

```bash
git clone https://github.com/dserrudos/soc-log-analysis-lab.git
cd soc-log-analysis-lab
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m soc_evidence_lab.main --serve
```

Abre `http://127.0.0.1:8080/files.html`. El servidor solo escucha en localhost.

## Importar un caso

Elige el formato y añade varios archivos de forma sucesiva. Panorama reúne contadores, actividad temporal, filtros y tabla. Investigación muestra la secuencia y el registro original de cada evento.

Formatos admitidos:

- Linux `auditd` en texto: grupos `SYSCALL` y `PATH` para creaciones, modificaciones confirmadas, eliminaciones y renombrados en x86_64 y AArch64.
- Linux `auth.log` en texto: autenticaciones SSH aceptadas o rechazadas. Indica año y zona horaria IANA, que no figuran en syslog clásico.
- Linux `inotify` en JSONL: cambios observados en una carpeta de práctica (creación, edición, renombrado y borrado). No atribuye la acción a una cuenta o proceso.
- Windows XML: eventos Security 4624, 4625, 4663 y 4660; Sysmon 11, 23 y 26.
- Windows EVTX binario: los mismos eventos, leídos con `python-evtx`.

Hay ejemplos ficticios para los tres formatos de texto. Máximo por archivo: 750 KB de texto o 5 MB de EVTX, con 5000 eventos. Los archivos se procesan localmente; el caso vive en la memoria de la página y desaparece al recargarla. La aplicación no instala agentes, no se conecta al sistema analizado y no activa su auditoría.

El panel distingue un derecho de escritura de una modificación probada. Un 4663 con `DELETE` solo indica uso del derecho; se marca eliminación si hay 4660 correlacionado por equipo, cuenta, proceso y handle. Sysmon 11 no distingue creación y sobrescritura. Una cuenta registrada tampoco identifica por sí sola a una persona. La lectura guiada usa reglas verificables; el tutor con IA es opcional y necesita configuración.

En el panel, abre **¿Dónde están los logs y cómo los exporto?** para ver una tabla de ubicaciones y los pasos gráficos o comandos para exportar SSH, auditd y EVTX. La guía distingue archivos locales de canales o diarios, limita los ejemplos de auditoría a una carpeta de laboratorio y explica que los eventos de archivos requieren auditoría activada antes de la actividad.

Los scripts `scripts/capture-real-windows.ps1`, `scripts/capture-real-windows-auth.ps1` y `scripts/capture-real-linux.py` sirven para pruebas controladas en una carpeta de laboratorio. Generan o exportan evidencias reales únicamente cuando el usuario los ejecuta; no contienen credenciales ni sustituyen una política de auditoría empresarial.

Tras importar registros, **Descargar borrador .md** genera sin IA un resumen local con fuentes, recuentos, cronología e ID de eventos. Es un punto de partida verificable, no una conclusión automática sobre un incidente; revisa los datos antes de compartirlo.

## Practicar sin registros propios

El **Generador de escenarios ficticios** crea casos de autenticación SSH en Linux, actividad de archivos auditd y actividad de archivos Windows, con variantes que incluyen accesos rechazados sin éxito y operaciones sin borrado confirmado. Los eventos se construyen en el servidor local y se validan con los mismos parsers de importación. Cada generación varía los datos ficticios, marca los eventos como FICTICIOS y muestra una pregunta antes de permitir abrir la explicación. No se envían registros a ningún modelo para generar el escenario. Si configuras el tutor IA, puedes analizar eventos sintéticos por separado después de seleccionarlos y dar consentimiento.

## Misiones SOC guiadas

Empieza por los dos recorridos **Aprende · El documento desaparecido · Windows** y **Practica · La carpeta de entregas · Linux**. Mantienen fechas y evidencias reproducibles para poder contrastar la solución. Incluyen ficha de captura, criterio de decisión, tres preguntas sobre campos, ayuda resaltada en el registro original y dos documentos ficticios que se reciben al consultar la tercera fuente. Windows permite cerrar una actividad autorizada; Linux permite escalar un borrado sin autorización y con impacto, sin atribuirlo al SSH posterior. La atribución humana no bloquea esta decisión operativa.

La revisión evalúa respuestas estructuradas y evidencias citadas, muestra cuatro habilidades y permite corregir y reintentar. La resolución se muestra tras responder las tres preguntas y citar los dos documentos; el texto libre no se califica semánticamente. El informe incluye documentos y resultados. El progreso conserva respuestas, citas y ayuda de campos; las cuatro misiones anteriores siguen disponibles sin borrar su progreso. Todo el aprendizaje funciona sin IA. El tutor opcional recibe también un resumen del contexto ficticio cuando ambos documentos están citados; la anonimización de eventos no elimina datos escritos libremente en las notas.

Abre `http://127.0.0.1:8080/mission.html` o pulsa **Empezar misión SOC** en el panel. Hay cuatro misiones: dos de Windows y dos de Linux, con borrados confirmados, derechos DELETE sin confirmación, cronologías que descartan una relación causal y avisos sin entrada o eliminación probadas. Cada misión empieza con una alerta y una fuente inicial; el estudiante consulta dos fuentes adicionales, marca eventos como evidencia, anota hipótesis y decide si cerrar, investigar o escalar. Puede pedir dos pistas. La revisión explica qué evidencias sostienen la decisión y qué límites tienen sin adelantar el ID del evento decisivo cuando aún no se ha citado; usa reglas locales verificables, no un modelo de IA.

Cada misión guarda automáticamente sus datos y notas en `localStorage` del navegador. **Retomar progreso guardado** recupera el caso elegido en ese mismo navegador; **Borrar progreso** lo reinicia sin afectar a la otra misión. Tras revisar una decisión se puede descargar un informe Markdown con las evidencias citadas y su registro original. Es material ficticio y no se guarda en el servidor. La revisión por reglas no envía nada a un proveedor de IA. Si configuras el tutor y das consentimiento para una revisión concreta, se envían la decisión, las tres notas y los campos normalizados de hasta 20 eventos seleccionados. Las líneas originales nunca se envían. La anonimización está activada por defecto. La respuesta de IA aparece por separado y no se guarda con el progreso.

## Configurar el tutor con IA

Para reiniciar el servidor local después de actualizar el código, ejecuta `./scripts/restart-local-ai.sh` en la VM. Reutiliza las variables de la terminal si siguen disponibles o pide la clave de forma oculta; no la guarda en el repositorio. Muestra el estado de IA al finalizar. También acepta un puerto como argumento para pruebas, por ejemplo `./scripts/restart-local-ai.sh 18082`.

El asistente es opcional. OpenRouter es el proveedor inicial; también se puede
usar otro endpoint compatible con la API de chat de OpenAI. Crea una clave en
el proveedor y configúrala únicamente en el entorno del servidor. Ejemplo en
Ubuntu:

```bash
read -rsp "Clave OpenRouter: " OPENROUTER_API_KEY; printf '\n'
export OPENROUTER_API_KEY
export AI_MODEL="proveedor/modelo"
export AI_API_BASE_URL="https://openrouter.ai/api/v1"
PYTHONPATH=src .venv/bin/python -m soc_evidence_lab.main --serve
```

En PowerShell usa `$env:OPENROUTER_API_KEY`, `$env:AI_MODEL` y
`$env:AI_API_BASE_URL` antes de arrancar el servidor. Para otro endpoint
compatible, configura `AI_API_BASE_URL` y el identificador que ese proveedor
requiera en `AI_MODEL`. La clave se lee solo en el servidor y nunca se incluye
en las respuestas al navegador. No la pongas en archivos versionados ni en el
código.

En el panel, marca las casillas de los eventos que quieras estudiar, deja la
anonimización activada y acepta el envío antes de pulsar **Analizar eventos
seleccionados**. Se envían hasta 20 eventos normalizados; las líneas originales
no se transmiten. Puedes desactivar la anonimización, pero el panel te advierte
que entonces se envían en claro cuentas, IP, equipos, rutas y procesos. La
respuesta es una explicación de apoyo: revisa sus referencias en el registro
original. Si el proveedor corta o vacía una respuesta, el servidor hace como
máximo un reintento y avisa si la explicación sigue incompleta; ese reintento
puede generar otra petición facturable. El endpoint no se prueba contra un
proveedor real hasta que configures una clave, lo que evita llamadas y cargos
involuntarios.

## Comprobar

```bash
./scripts/check.sh
```

La versión funcional se puede ejecutar sin IA. El servidor escucha solo en localhost; para usar el puerto habitual de este laboratorio: `PYTHONPATH=src .venv/bin/python -m soc_evidence_lab.main --serve --port 18081`.

El caso SSH original sigue disponible en `http://127.0.0.1:8080/index.html`.

La siguiente ampliación prevista es ofrecer generación de escenarios guiada por un modelo, siempre separada del análisis de registros importados. Consulta `design/ai-practice-generation.md`.
