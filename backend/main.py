"""
Phalanx AI — FastAPI Backend
Multi-Agent Phishing Detection System
Powered by Google ADK + Gemini

POST /analyze — SSE endpoint that streams agent activity in real-time.
"""

import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse
from dotenv import load_dotenv

# Add backend directory to path for module imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

load_dotenv()

from agents.orchestrator import orchestrate_analysis


# ──────────────────────────────────────────────────────────────
# App Configuration
# ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    print("[Phalanx AI] Multi-Agent Defense System")
    print("[Phalanx AI] Multi-Agent Defense. Zero Compromise.")
    print("[Phalanx AI] Backend starting on http://0.0.0.0:8000")
    yield
    print("[Phalanx AI] Backend shutting down...")


app = FastAPI(
    title="Phalanx AI",
    description="Multi-Agent Phishing Detection System — Multi-Agent Defense. Zero Compromise.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ──────────────────────────────────────────────────────────────
# Request / Response Models
# ──────────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    input_type: str = Field(
        ...,
        description="Type of input: 'email' or 'url'",
        pattern="^(email|url)$",
    )
    content: str = Field(
        ...,
        description="The email text or URL to analyze",
        min_length=1,
        max_length=50000,
    )


# ──────────────────────────────────────────────────────────────
# Health Check
# ──────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    return {
        "name": "Phalanx AI",
        "tagline": "Multi-Agent Defense. Zero Compromise.",
        "version": "1.0.0",
        "status": "operational",
        "agents": [
            "Orchestrator (The Commander)",
            "Email Analyzer (The Scout)",
            "URL Scanner (The Ranger)",
            "Risk Scorer (The Strategist)",
            "Report Generator (The Herald)",
        ],
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}


# ──────────────────────────────────────────────────────────────
# Main Analysis Endpoint (SSE Streaming)
# ──────────────────────────────────────────────────────────────

@app.post("/analyze")
async def analyze(request: AnalyzeRequest):
    """
    Analyze email text or URL for phishing threats.
    Returns Server-Sent Events (SSE) stream with real-time agent status updates.
    
    Each SSE event contains:
    {
        "agent": "agent_name",
        "status": "working" | "done" | "waiting",
        "finding": "brief finding text",
        "timestamp": "ISO timestamp"
    }
    
    Final event contains the complete analysis result.
    """
    input_type = request.input_type
    content = request.content

    async def event_generator():
        # Event queue for SSE streaming
        event_queue = asyncio.Queue()

        async def event_callback(agent_name: str, status: str, finding: str = ""):
            """Callback function that agents call to emit SSE events."""
            event_data = {
                "agent": agent_name,
                "status": status,
                "finding": finding,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            await event_queue.put(event_data)

        # Run the orchestration in a background task
        async def run_analysis():
            try:
                result = await orchestrate_analysis(
                    input_type=input_type,
                    content=content,
                    event_callback=event_callback,
                )
                # Send the final result
                await event_queue.put({
                    "agent": "system",
                    "status": "complete",
                    "finding": "Analysis complete",
                    "result": result,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
            except Exception as e:
                await event_queue.put({
                    "agent": "system",
                    "status": "error",
                    "finding": f"Analysis failed: {str(e)}",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })

        # Start the analysis task
        analysis_task = asyncio.create_task(run_analysis())

        # Yield events as they come in
        while True:
            try:
                event_data = await asyncio.wait_for(event_queue.get(), timeout=60.0)
                yield {
                    "event": "agent_update",
                    "data": json.dumps(event_data),
                }

                # Stop streaming after final result or error
                if event_data.get("status") in ("complete", "error"):
                    break

            except asyncio.TimeoutError:
                # Send keepalive
                yield {
                    "event": "keepalive",
                    "data": json.dumps({"timestamp": datetime.now(timezone.utc).isoformat()}),
                }

        # Ensure the task is done
        await analysis_task

    return EventSourceResponse(event_generator())


# ──────────────────────────────────────────────────────────────
# Run with Uvicorn
# ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )
