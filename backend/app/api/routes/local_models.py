"""Admin: detect OpenAI-compatible model servers on operator-approved hosts.

``POST /integrations/local-models/detect`` probes the fixed catalog of local
gateways (Ollama, LM Studio, vLLM, llama.cpp, LiteLLM, ...) on the hosts in
``LOCAL_MODEL_DISCOVERY_HOSTS`` and returns presets the settings page can
offer. The request takes no host, port or URL, so it cannot reach anything the
operator did not allow. POST so the app-wide RBAC map applies
``integrations.manage`` (see ``app.core.permissions``).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import require_admin
from app.models.user import User
from app.services.agent.local_model_discovery import discover_local_models

router = APIRouter(prefix="/integrations/local-models", tags=["Integrations"])


@router.post("/detect")
async def detect_local_models(current_user: User = Depends(require_admin)) -> dict:
    result = await discover_local_models()
    try:
        from app.services.platform_audit import record as audit

        audit("llm.local_models.detect", user=current_user,
              organization_id=getattr(current_user, "organization_id", None),
              target="local-models",
              detail={"detected": len(result.get("presets") or []), "probed": result.get("probed", 0)})
    except Exception:  # audit is best-effort
        pass
    return result
