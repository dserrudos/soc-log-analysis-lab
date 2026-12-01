# Conceptos visuales de SOC Evidence Lab

Los tres bocetos son imágenes conceptuales, no pantallas funcionales. Los
números, fechas y nombres que aparecen en ellas son datos de ejemplo y pueden
ser incoherentes; la implementación tendrá que calcularlos a partir de los
registros importados.

| Concepto | Enfoque | Ventaja | Riesgo |
| --- | --- | --- | --- |
| A · Panel oscuro | Visión operativa clásica | Muestra volumen y tendencias de un vistazo | Puede resultar denso para alguien que empieza |
| B · Investigación clara | Línea temporal y fuentes | Facilita leer y citar eventos | Ofrece menos contexto global inmediato |
| C · Híbrido recomendado | Panorama e investigación como dos vistas del mismo caso | Combina contexto con trazabilidad | Exige mantener sincronizados filtros y selección entre vistas |

La dirección de producto propuesta es **C**, con la claridad de la línea
temporal de **B**. El usuario importa un archivo Windows EVTX o Linux auth.log,
comprueba qué se ha procesado, alterna entre panorama e investigación y crea
una conclusión que distingue hechos, hipótesis y comprobaciones pendientes.
Cada afirmación del asistente debe enlazar a eventos concretos. No debe mostrar
porcentajes de certeza inventados ni presentar una hipótesis como hecho.

Referencias funcionales consultadas:

- [Wazuh Dashboard](https://documentation.wazuh.com/current/getting-started/components/wazuh-dashboard.html): paneles, exploración de eventos y agentes.
- [Elastic Security Detection & Response](https://www.elastic.co/guide/en/security/current/detection-response-dashboard.html): resumen operativo y paso a la línea temporal.
- [Elastic Security Timeline](https://www.elastic.co/guide/en/security/current/timelines-ui.html): investigación por eventos, campos y filtros.

El objetivo de diferenciación es la explicación respaldada por eventos y el
aprendizaje práctico durante el análisis, no afirmar que el producto supera hoy
a esas plataformas.

## Dirección elegida: C en modo oscuro

La siguiente serie desarrolla la opción C en cuatro pantallas:

1. `concepto-c-01-importacion-oscura.png`: importar, validar y previsualizar
   registros originales junto a los campos interpretados.
2. `concepto-c-02-panorama-oscuro.png`: dashboard filtrable y panorama del caso.
3. `concepto-c-03-investigacion-ia.png`: eventos y registro original a la
   izquierda; revisión de hipótesis con IA y citas a la derecha.
4. `concepto-c-04-informe.png`: conclusión del analista, fuentes, lagunas y
   exportación reproducible.

Requisitos de producto que deben sobrevivir al paso de imagen a código:

- Dos vistas del **mismo caso**: Panorama e Investigación comparten filtros,
  rango temporal y evento seleccionado.
- La importación distingue archivo original, campos interpretados, errores del
  parser y zona horaria. Empezar por `auth.log`; añadir EVTX con un parser real
  y casos de prueba, sin fingir que ya se admite.
- La IA es opcional y actúa **después** de validar los registros. Revisa la
  hipótesis escrita por la persona, cita IDs de eventos existentes, separa
  hechos de inferencias y propone comprobaciones. Nunca modifica el log.
- Si la IA usa un proveedor externo, se debe explicar y pedir activación
  explícita antes de enviar datos. La opción local no debe prometerse hasta
  estar implementada y medida.
- El informe conserva enlaces a registros originales y distingue lo escrito
  por el analista de las sugerencias de IA.
- No usar puntuaciones de certeza inventadas ni declarar acceso legítimo o
  compromiso sin pruebas suficientes.

Los bocetos generados pueden contener cifras, fechas o IDs incoherentes.
Sirven para decidir la estructura visual; la aplicación funcional calculará
todos los datos a partir de un conjunto de registros validado.
