#!/bin/bash
# start.sh - Launch NULLBREACH (RedSentry) Backend + Frontend

# Colors
GREEN='\033[0;32m'
CYAN='\033[0,36m'
RED='\033[0,31m'
NC='\033[0m'

echo -e "${CYAN}Cleaning up existing processes...${NC}"
lsof -ti:8000 | xargs kill -9 2>/dev/null || true
lsof -ti:5173 | xargs kill -9 2>/dev/null || true

echo -e "${CYAN}Starting NULLBREACH Autonomous Pentest Pipeline...${NC}"

# Check for .env
if [ ! -f .env ]; then
    echo -e "${RED}Warning: .env file not found. Creating from template...${NC}"
    cp .env.example .env 2>/dev/null || touch .env
fi

# Set environment
export PYTHONPATH=$(pwd)
export AUTO_APPROVE=true
export LANGGRAPH_ALLOWED_MSGPACK_MODULES="backend.models.agent_outputs"

# 1. Start Backend in background but piping to terminal
echo -e "${GREEN}Launching FastAPI Backend on port 8000...${NC}"
./venv/bin/python3 backend/main.py &
BACKEND_PID=$!

# 2. Start Frontend
echo -e "${GREEN}Launching React Frontend on port 5173...${NC}"
cd frontend
npm run dev &
FRONTEND_PID=$!
cd ..

echo -e "${CYAN}--------------------------------------------------${NC}"
echo -e "Dashboard ready at http://localhost:5173"
echo -e "Press Ctrl+C to stop both services."
echo -e "${CYAN}--------------------------------------------------${NC}"

# Cleanup on exit
trap "echo -e '${RED}Stopping services...${NC}'; kill $BACKEND_PID $FRONTEND_PID; exit" INT TERM
wait
