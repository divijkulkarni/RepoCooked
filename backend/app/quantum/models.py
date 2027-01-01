"""Separate, scan-owned inventory. No source text, key data or certificate subjects."""

from sqlalchemy import Column, ForeignKey, Integer, String

from app.core.database import Base, JSONBType


class Inventory(Base):
    __tablename__ = "quantum_inventory"
    scan_id = Column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    profile = Column(String(20), nullable=False, index=True)
    summary = Column(JSONBType, nullable=True)
    snapshot = Column(JSONBType, nullable=True)


class Asset(Base):
    __tablename__ = "quantum_assets"
    scan_id = Column(
        String(36),
        ForeignKey("quantum_inventory.scan_id", ondelete="CASCADE"),
        primary_key=True,
    )
    ordinal = Column(Integer, primary_key=True)
    category = Column(String(30), nullable=False)
    search = Column(String(960), nullable=False)
    data = Column(JSONBType, nullable=False)
