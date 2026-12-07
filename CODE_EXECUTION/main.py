"""HTTP entry point for the Lenovo restoration classifier."""

from typing import Any

from agentic_utils.middleware import AuthMiddleware
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from itops_diag_lenovo_restoration_tool import classify_restoration

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(AuthMiddleware)


@app.post("/")
async def tool(request: Request) -> dict[str, Any]:
    """Classify Lenovo diagnostic evidence and return a restoration recommendation."""
    try:
        payload = await request.json()
        return classify_restoration(payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "Healthy"}


# Don't change these lines
# ======================
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, port=5000, host="0.0.0.0")
