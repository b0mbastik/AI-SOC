"""HTTP API."""

import re
from typing import Annotated
import uuid

from fastapi import Depends, Depends, FastAPI, HTTPException, Header
from app.analysis import analyse_alert
from app.schemas import AnalyseResponse, SecurityAlert, SecurityAlert

from app.schemas import AnalyseResponse
from app.llm.base import LLMClient

app = FastAPI(title="AI-SOC")


def get_llm() -> LLMClient:
    raise NotImplementedError("LLMClient dependency must be overridden in tests or production")

def get_analyst_id(x_analyst_id: Annotated[str, Header()] = None) -> str:
    """Extract the analyst ID from the request header."""
    if x_analyst_id is None or re.fullmatch(r"^[a-zA-Z0-9_-]{1,64}", x_analyst_id) is None:
        raise HTTPException(status_code=401, detail="Invalid X-Analyst-ID header")
    return x_analyst_id

@app.post("/analyse", response_model = AnalyseResponse)
async def analyse(
    alert: SecurityAlert,
    llm: Annotated[LLMClient, Depends(get_llm)],
    _analyst_id: Annotated[str, Depends(get_analyst_id)] = None,
) -> AnalyseResponse:
    analysis = await analyse_alert(llm, alert)
    return AnalyseResponse(incident_id=uuid.uuid4().hex, analysis=analysis)

