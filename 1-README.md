# SOC Log Analysis Lab

Laboratorio local en Python para aprender a investigar registros de seguridad sin confundir **evidencia** con **suposición**. Importas logs de Windows y Linux, los ves en un panel (cronología, filtros, registro original de cada evento) y practicas con casos y misiones guiadas.

> Proyecto personal de aprendizaje (análisis defensivo, SOC nivel 1). Todos los datos de ejemplo son ficticios.

## Qué hace

- Importa **Linux auditd** (texto), **Linux auth.log** (SSH aceptado/rechazado), **Linux inotify** (JSONL), **Windows XML** (Security 4624, 4625, 4663, 4660; Sysmon 11, 23, 26) y **Windows EVTX**.
- Distingue un derecho de escritura de una modificación probada: un 4663 con `DELETE` solo indica uso del derecho; se marca borrado si hay un 4660 correlacionado (equipo, cuenta, proceso y handle).
- Panel con panorama (contadores, actividad temporal, tabla) e investigación (secuencia y línea original de cada evento).
- Generador de escenarios ficticios y 4 misiones SOC guiadas (2 Windows, 2 Linux) con revisión de respuestas y evidencias citadas.
- Borrador de informe en `.md` generado sin IA, con fuentes, recuentos, cronología e ID de eventos.
- Tutor con IA **opcional** (OpenRouter u otro endpoint compatible). Anonimiza por defecto y no envía las líneas originales.

## Requisitos

Python 3.12 o superior. Dependencias: `python-evtx`, `defusedxml`.

## Cómo ejecutarlo

```bash
git clone https://github.com/dserrudos/soc-log-analysis-lab.git
cd soc-log-analysis-lab
python3 -m venv .venv
.venv/bin/pip install -e .
PYTHONPATH=src .venv/bin/python -m soc_evidence_lab.main --serve
```

Abre `http://127.0.0.1:8080/files.html`. El servidor solo escucha en localhost y los archivos se procesan en local. Pruebas: `./scripts/check.sh`.

Guía completa (formatos, misiones, tutor con IA): [docs/guia-completa.md](docs/guia-completa.md).

## Límites

- Máximo por archivo: 750 KB de texto o 5 MB de EVTX, 5000 eventos.
- El caso vive en la memoria de la página y se pierde al recargar (las misiones guardan progreso en `localStorage`).
- Es una herramienta de estudio: el borrador no es una conclusión sobre un incidente real.
- No importes registros reales de trabajo sin autorización.

## Qué demuestra

Lectura y correlación de eventos de Windows y Linux, criterio para no sobreinterpretar un log, Python con pruebas automáticas y una herramienta defensiva que protege los datos por defecto.
