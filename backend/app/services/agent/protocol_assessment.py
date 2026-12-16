"""GraphQL, WebSocket and gRPC assessment tools for the Aegis tool manager.

``ASMToolsManager`` mixes in ``ProtocolAssessmentTools`` and registers every
name in ``PROTOCOL_TOOLS``. Planner docs, phases and specialist grants live in
``protocol_common`` so importing them stays cheap.
"""

from __future__ import annotations

from app.services.agent.graphql_assessment import GraphQLAssessment
from app.services.agent.graphql_subscriptions import GraphQLSubscriptions
from app.services.agent.grpc_assessment import GrpcAssessment
from app.services.agent.protocol_common import (
    PROTOCOL_SPECIALIST_TOOLS, PROTOCOL_TOOL_DOCS, PROTOCOL_TOOL_PHASES, PROTOCOL_TOOLS,
)
from app.services.agent.websocket_assessment import WebSocketAssessment


class ProtocolAssessmentTools(GraphQLAssessment, GraphQLSubscriptions, WebSocketAssessment,
                              GrpcAssessment):
    """Protocol-aware probes; each method is an agent tool named in PROTOCOL_TOOLS."""


__all__ = ["ProtocolAssessmentTools", "PROTOCOL_TOOLS", "PROTOCOL_TOOL_DOCS",
           "PROTOCOL_TOOL_PHASES", "PROTOCOL_SPECIALIST_TOOLS"]
