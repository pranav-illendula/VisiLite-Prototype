from fastapi import APIRouter, Depends

from app.security.auth import require_api_token

router = APIRouter(dependencies=[Depends(require_api_token)])


@router.get("/debug")
def debug():
    return {"status": "ok"}
