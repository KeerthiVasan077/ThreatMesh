import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.models import AssetCriticality


class AssetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    cpe_uri: str = Field(..., min_length=1, max_length=500)
    vendor: str = Field(..., min_length=1, max_length=100)
    product: str = Field(..., min_length=1, max_length=100)
    version: str = Field(..., min_length=1, max_length=100)
    criticality: AssetCriticality


class AssetResponse(BaseModel):
    id: uuid.UUID
    name: str
    cpe_uri: str
    vendor: str
    product: str
    version: str
    criticality: AssetCriticality
    created_at: datetime

    model_config = {"from_attributes": True}
