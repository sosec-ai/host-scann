#!/bin/bash
# Quick launcher for system-vuln-scanner

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"

if [ ! -d "$VENV_DIR" ]; then
    echo "Virtual environment not found. Creating..."
    cd "$SCRIPT_DIR"
    python3 -m venv venv
    source venv/bin/activate
    pip install -e .
else
    source "$VENV_DIR/bin/activate"
fi

export PYTHONPATH="$SCRIPT_DIR/src:$PYTHONPATH"

# Run with all arguments
python -m system_vuln_scanner "$@"
