# Actividad de archivos · plan de implementación

## Objetivo

Investigar qué cuenta y proceso aparecen asociados a la creación, modificación
confirmada o eliminación de un archivo, con acceso al registro original. La
cuenta no identifica necesariamente a una persona.

## Entrega 1 · Linux auditd (implementada)

- Importar un `.log`/`.txt` exportado de auditd sin instalar agentes ni cambiar
  la configuración del equipo analizado.
- Agrupar líneas `SYSCALL` y `PATH` por ID de auditoría; aceptar solo operaciones
  exitosas con ruta y clasificaciones respaldadas por el evento.
- Mostrar panorama y línea temporal como dos vistas del mismo conjunto,
  con filtros de acción y texto compartidos.
- Abrir el evento para ver ruta, UID, proceso y líneas originales.
- Incluir un ejemplo ficticio y pruebas de clasificación y del endpoint HTTP.

## Entrega 2 · Mejorar la importación (implementada)

- Implementado: mostrar grupos omitidos y motivo (operación fallida, ruta
  ausente o semántica insuficiente), líneas no reconocidas y rango original UTC.
- Implementado: selector de hora local/UTC, renombrados como una sola acción y
  llamadas adicionales en x86_64 y AArch64. Abrir para escritura no se trata
  como modificación efectiva.
- Pendiente: contrastar con exportaciones reales de varias distribuciones y
  versiones de auditd, además de probar más variantes de `PATH` y arquitecturas.

Las tablas de llamadas numéricas proceden del [kernel Linux x86_64](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl)
y de su [tabla genérica para AArch64](https://github.com/torvalds/linux/blob/master/tools/include/uapi/asm-generic/unistd.h).

## Entrega 3 · Windows y autenticación Linux (implementada)

- Importar XML o EVTX de Security y Sysmon. Reconocer 4624/4625, 4663/4660
  y Sysmon 11/23/26; correlacionar 4663/4660 solo si coinciden equipo,
  cuenta, proceso, handle y un intervalo de hasta cinco minutos.
- Importar `auth.log` de Linux con año y zona horaria declarados por el usuario.
- Combinar fuentes en un caso local, con dashboard oscuro, filtros y vista de
  investigación que enlaza cada acción a su registro original.
- Pendiente de ampliación: más formatos y variantes reales, correlación
  multiarchivo y una indicación específica de política de auditoría/SACL
  ausente cuando no aparezcan eventos esperados.

## Entrega 4 · IA e informe

- IA optativa para revisar una hipótesis del analista sobre los eventos
  seleccionados. Cada hecho citado deberá apuntar a IDs existentes.
- Exportar un informe que separe hechos, inferencias, comprobaciones pendientes
  y registros originales. Decidir el tratamiento de datos antes de conectar
  cualquier proveedor externo.

Ninguna entrega afirma que pueda reconstruir cambios no registrados ni
identificar a la persona física detrás de una cuenta.
