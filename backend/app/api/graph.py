import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.schemas.graph import GraphPathsResponse, GraphSummaryResponse
from app.services.graph_engine import get_graph_paths, get_graph_summary

router = APIRouter(prefix="/api/graph", tags=["graph"])


@router.get("/paths", response_model=GraphPathsResponse)
async def graph_paths(
    asset_id: uuid.UUID | None = Query(default=None),
    min_cvss: float = Query(default=0.0, ge=0.0, le=10.0),
    exploits_only: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
) -> GraphPathsResponse:
    return await get_graph_paths(
        db,
        asset_id=asset_id,
        min_cvss=min_cvss,
        exploits_only=exploits_only,
    )


@router.get("/summary", response_model=GraphSummaryResponse)
async def graph_summary(db: AsyncSession = Depends(get_db)) -> GraphSummaryResponse:
    return await get_graph_summary(db)
