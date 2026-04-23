#!/bin/bash
#
# Quick Start Script for NULLBREACH
# Usage: ./run.sh <repo_path>
#

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# Activate venv if exists
if [ -d "venv" ]; then
    source venv/bin/activate
fi

# Check for .env file
if [ ! -f ".env" ]; then
    echo "Creating .env from template..."
    cp .env.example .env
    echo ""
    echo "=== IMPORTANT ==="
    echo "Edit .env and set LLM_API_KEY with your Cerebras key"
    echo "Get free key at: https://cloud.cerebras.ai"
    echo ""
    exit 1
fi

# Check for API key
source .env
if [ -z "$LLM_API_KEY" ] && [ -z "$ANTHROPIC_API_KEY" ]; then
    echo "ERROR: Set LLM_API_KEY in .env"
    echo "Get free key at: https://cloud.cerebras.ai"
    exit 1
fi

# Default to Cerebras if not set
export LLM_PROVIDER=${LLM_PROVIDER:-cerebras}
export NULLBREACH_DEV_MODE=true

echo "Running NULLBREACH scan..."
echo "Provider: $LLM_PROVIDER"
echo "Model: ${MODEL_NAME:-llama-3.3-70b}"
echo "Target: $1"
echo ""

# Run with correct PYTHONPATH
export PYTHONPATH="$SCRIPT_DIR/backend:$SCRIPT_DIR/agents:$SCRIPT_DIR/cache:$SCRIPT_DIR"

python -m backend.cli.main scan "$1" --sandbox-check