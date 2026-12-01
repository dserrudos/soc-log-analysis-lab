#!/usr/bin/env bash
# Reinicia el laboratorio local sin guardar ni mostrar la clave del proveedor.
set -euo pipefail

cd "$(dirname "$0")/.."
port="${1:-18081}"
if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
  echo "Indica un puerto entre 1 y 65535." >&2
  exit 2
fi

if [[ -z "${AI_API_KEY:-}" && -z "${OPENROUTER_API_KEY:-}" ]]; then
  read -r -s -p "Clave OpenRouter: " OPENROUTER_API_KEY
  printf '\n'
  export OPENROUTER_API_KEY
fi
export AI_MODEL="${AI_MODEL:-deepseek/deepseek-v4-flash-0731}"

mapfile -t running < <(ps -eo pid=,args= | awk -v port="$port" '$3 == "-m" && $4 == "soc_evidence_lab.main" && $5 == "--serve" && $6 == "--port" && $7 == port { print $1 }')
if (( ${#running[@]} > 1 )); then
  echo "Hay varios procesos del laboratorio en ese puerto; revísalos antes de reiniciar." >&2
  exit 1
fi
if (( ${#running[@]} == 1 )); then
  kill "${running[0]}"
  for _ in {1..20}; do
    if ! kill -0 "${running[0]}" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if kill -0 "${running[0]}" 2>/dev/null; then
    echo "El proceso anterior no se detuvo; no se inició otro servidor." >&2
    exit 1
  fi
fi

nohup env PYTHONPATH=src .venv/bin/python -m soc_evidence_lab.main --serve --port "$port" >"/tmp/soc-evidence-lab-${port}.log" 2>&1 </dev/null &
new_pid=$!
sleep 1
if ! kill -0 "$new_pid" 2>/dev/null; then
  echo "El servidor nuevo no arrancó. Revisa /tmp/soc-evidence-lab-${port}.log." >&2
  exit 1
fi
echo "Servidor reiniciado (PID $new_pid). Estado de IA:"
curl --fail --silent --show-error "http://127.0.0.1:${port}/api/ai/status"
printf '\n'
