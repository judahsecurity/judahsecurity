"""Application graph for a host asset: how its pages and endpoints connect, and
what has been tested on each (services/app_graph.py).

Nodes are endpoint shapes on the asset's host: method plus path with id-like
segments collapsed (``GET /api/orders/{id}``), so one node stands for every
order. Edges carry a relation (links_to, submits, calls, loads_script,
defines, flows_value, redirects_to, renders), the identity it was seen under
and value-free detail. Nothing here stores parameter values, tokens or bodies.
"""

from datetime import datetime

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
)

from app.db.database import Base


class AppGraphNode(Base):
    __tablename__ = "app_graph_nodes"
    __table_args__ = (
        UniqueConstraint("asset_id", "node_key", name="uq_app_graph_node"),
        Index("ix_app_graph_node_org_asset", "organization_id", "asset_id"),
    )

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    # sha256(method|shape)
    node_key = Column(String(64), nullable=False)
    method = Column(String(16), nullable=False, default="GET")
    shape = Column(String(512), nullable=False, default="/")
    # page | api | form | script | external
    kind = Column(String(16), nullable=False, default="page")
    parameters = Column(JSON, default=list)
    # identity -> last HTTP status seen ("anonymous": 401, "user_a": 200)
    statuses = Column(JSON, default=dict)
    # test_type -> {"outcome": ..., "parameter": ..., "at": iso}; dead ends included
    tests = Column(JSON, default=dict)
    # candidate/finding ids with status and class
    candidates = Column(JSON, default=list)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "method": self.method, "shape": self.shape, "kind": self.kind,
            "parameters": list(self.parameters or []), "statuses": dict(self.statuses or {}),
            "tests": dict(self.tests or {}), "candidates": list(self.candidates or []),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class AppGraphEdge(Base):
    __tablename__ = "app_graph_edges"
    __table_args__ = (
        UniqueConstraint("asset_id", "edge_key", name="uq_app_graph_edge"),
        Index("ix_app_graph_edge_org_asset", "organization_id", "asset_id"),
        Index("ix_app_graph_edge_src", "asset_id", "src_key"),
        Index("ix_app_graph_edge_dst", "asset_id", "dst_key"),
    )

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    # sha256(rel|src_key|dst_key|identity)
    edge_key = Column(String(64), nullable=False)
    rel = Column(String(24), nullable=False)
    src_key = Column(String(64), nullable=False)
    dst_key = Column(String(64), nullable=False)
    src = Column(String(560), nullable=False)   # "GET /cart"
    dst = Column(String(560), nullable=False)   # "POST /api/cart/{id}"
    identity = Column(String(64), nullable=False, default="")
    # value-free: field/location/value type for flows, status for redirects
    detail = Column(JSON, default=dict)
    evidence_ids = Column(JSON, default=list)
    seen = Column(Integer, nullable=False, default=1)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "rel": self.rel, "src": self.src, "dst": self.dst,
            "identity": self.identity or "", "detail": dict(self.detail or {}),
            "evidence_ids": list(self.evidence_ids or []), "seen": int(self.seen or 1),
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }
