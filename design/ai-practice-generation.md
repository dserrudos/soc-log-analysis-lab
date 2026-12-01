# Siguiente ampliación · Generación guiada de escenarios con IA

El generador local de tres escenarios ficticios ya está implementado. Este
documento describe una posible ampliación futura con IA; no es necesaria para
usar el generador actual.

## Objetivo

Permitir que un estudiante practique sin disponer de registros propios ni
configurar auditoría en un equipo real. El generador crea un caso coherente y
ficticio en uno de los formatos que ya importa el laboratorio.

## Flujo previsto

1. Elegir Linux SSH, Linux auditd o Windows XML; EVTX binario no se genera con
   un modelo de texto.
2. Elegir una intención didáctica, por ejemplo: errores de contraseña seguidos
   de acceso correcto, o escritura permitida frente a modificación confirmada.
3. Pedir a la IA un conjunto acotado de eventos en un formato estructurado y
   con identidades, equipos e IP de documentación reservados para ejemplos.
4. Validar el formato con el importador real y rechazar la salida mal formada o
   que exceda los límites antes de mostrarla.
5. Cargarlo como un caso marcado claramente como **FICTICIO**, con una pregunta
   de investigación y una respuesta docente separada que no se muestre al
   estudiante hasta que termine.

## Criterios de aceptación

- Funciona sin registros del usuario; solo se envía la solicitud de escenario.
- La respuesta no puede crear eventos fuera de los formatos admitidos.
- El parser verifica cada evento generado y muestra errores de validación.
- Los identificadores e IP pertenecen a rangos reservados para documentación.
- El escenario se etiqueta como sintético en todas las vistas y exportaciones.
- El usuario puede elegir un caso estático de práctica si no configura IA.
- El modelo no recibe datos importados ni líneas originales para generar casos.
- Pruebas con respuestas de modelo simuladas; la prueba real es opcional y
  requiere clave configurada y consentimiento explícito.

## Decisión de diseño

El generador se mantendrá separado del tutor que interpreta evidencia real.
Así se evita que datos del equipo aparezcan accidentalmente en una petición de
creación de ejemplos y se puede validar el material antes de enseñarlo.
