import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.models import Asset
from app.schemas.assets import AssetCreate, AssetResponse

router = APIRouter(prefix="/api/assets", tags=["assets"])


@router.get("", response_model=list[AssetResponse])
async def list_assets(db: AsyncSession = Depends(get_db)) -> list[AssetResponse]:
    result = await db.execute(select(Asset).order_by(Asset.created_at.desc()))
    assets = result.scalars().all()
    return [AssetResponse.model_validate(a) for a in assets]


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreate,
    db: AsyncSession = Depends(get_db),
) -> AssetResponse:
    asset = Asset(
        id=uuid.uuid4(),
        name=payload.name,
        cpe_uri=payload.cpe_uri,
        vendor=payload.vendor,
        product=payload.product,
        version=payload.version,
        criticality=payload.criticality,
    )
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return AssetResponse.model_validate(asset)


@router.delete("/{asset_id}")
async def delete_asset(
    asset_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found")
    await db.delete(asset)
    await db.commit()
    return {"deleted": True, "id": str(asset_id)}
