"""Prowl governance: risky-action approval, explainable risk score with
prompt-injection taint, and a hash-chained audit log.

See docs/PROWL_GOVERNANCE.md. Modelled on ARTEX-Ultra ``security/policy``,
``security/audit`` and ``server/rbac.go`` (independent implementation).
"""

from app.services.agent.governance.hooks import (  # noqa: F401
    approval_requirement,
    audit_event,
    note_shield_report,
    pre_tool_call,
)
