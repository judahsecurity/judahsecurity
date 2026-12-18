"""Main FastAPI application entry point."""

import asyncio
import logging
import os
from fastapi import FastAPI, Request
from fastapi import Depends
from fastapi.middleware.cors import CORSMiddleware
from app.api.permissions_dep import enforce_route_permission
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import or_
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.rate_limit import register_rate_limiting
from app.db.database import engine, Base, SessionLocal
from app.core.security import get_password_hash
from app.models.user import User, UserRole
from app.models.scan_profile import ScanProfile, DEFAULT_PROFILES
from app.models.netblock import Netblock  # Import to ensure table creation
from app.models.finding_exception import FindingException  # Required for Vulnerability relationship resolution
from app.models.jira_integration import JiraIntegration, JiraTicket  # noqa: F401 — ensure tables are created
from app.models.servicenow_integration import ServiceNowIntegration, ServiceNowDelivery  # noqa: F401 — ensure tables are created
from app.models.censys_integration import CensysAsmIntegration  # noqa: F401 — ensure table is created
from app.models.wiz_integration import WizIntegration, WizApplicationEndpoint, WizAssetLink  # noqa: F401 — ensure tables are created
from app.models.tenable_integration import TenableVmIntegration  # noqa: F401 — ensure table is created
from app.models.hackerone_integration import HackerOneIntegration, HackerOneReportLink  # noqa: F401 — ensure tables are created
from app.models.panorama_integration import PanoramaIntegration  # noqa: F401 — ensure table is created
from app.models.f5_integration import F5Integration  # noqa: F401 — ensure table is created
from app.models.netbrain_integration import NetBrainIntegration  # noqa: F401 — ensure table is created
from app.models.akamai_integration import AkamaiWafIntegration  # noqa: F401 — ensure table is created
from app.models.cloudflare_integration import CloudflareWafIntegration  # noqa: F401 — ensure table is created
from app.models.custom_nuclei_template import CustomNucleiTemplate  # noqa: F401 — ensure table is created
from app.api.routes import auth, users, organizations, assets, vulnerabilities, scans, discovery, nuclei, ports, screenshots, external_discovery, waybackurls, netblocks, labels, scan_schedules, scan_profiles, tools, sni_discovery, scan_config, acquisitions, oracle, agent
from app.api.routes import integrations
from app.api.routes import finding_evidence as finding_evidence_router
from app.api.routes import report_review as report_review_router
from app.api.routes import business_apps as business_apps_router
from app.api.routes import scoring as scoring_router
from app.api.routes import posture as posture_router
from app.api.routes import threat_intel as threat_intel_router
from app.api.routes import custom_templates as custom_templates_router
from app.api.routes import remediation as remediation_router
from app.api.routes import exceptions as exceptions_router
from app.api.routes import github_secrets as github_secrets_router
from app.api.routes import agent_knowledge as agent_knowledge_router
from app.api.routes import agent_confirmations as agent_confirmations_router
from app.api.routes import agent_interception as agent_interception_router
from app.api.routes import agent_run_insights as agent_run_insights_router
from app.api.routes import sandbox_host_mappings as sandbox_host_mappings_router
from app.api.routes import agent_run_queue as agent_run_queue_router
from app.api.routes import asset_scope_rules as asset_scope_rules_router
from app.api.routes import agent_integrations as agent_integrations_router
from app.api.routes import agent_run_work as agent_run_work_router
from app.api.routes import agent_orchestrator_chat as agent_orchestrator_chat_router
from app.api.routes import agent_definitions as agent_definitions_router
from app.api.routes import agent_assistants as agent_assistants_router
from app.api.routes import agent_reporter as agent_reporter_router
from app.api.routes import agent_target_gate as agent_target_gate_router
from app.api.routes import agent_adb as agent_adb_router
from app.api.routes import agent_waf as agent_waf_router
from app.api.routes import agent_skill_library as agent_skill_library_router
from app.api.routes import agent_custom_tools as agent_custom_tools_router
from app.api.routes import agent_prompts as agent_prompts_router
from app.api.routes import agent_workspace as agent_workspace_router
from app.api.routes import asset_imports as asset_imports_router
from app.api.routes import scopesentry as scopesentry_router
from app.api.routes import admin_logs as admin_logs_router
from app.api.routes import admin_key_rotation as admin_key_rotation_router
from app.api.routes import system_updates as system_updates_router
from app.api.routes import agent_tool_stats as agent_tool_stats_router
from app.api.routes import sandbox_control as sandbox_control_router
from app.api.routes import agent_runs as agent_runs_router
from app.api.routes import agent_traffic_shaping as agent_traffic_shaping_router
from app.api.routes import agent_scope_pins as agent_scope_pins_router
from app.api.routes import agent_traffic as agent_traffic_router
from app.api.routes import agent_run_control as agent_run_control_router
from app.api.routes import agent_shared_browser as agent_shared_browser_router
from app.api.routes import agent_engine_memory as agent_engine_memory_router
from app.api.routes import notification_channels as notification_channels_router
from app.api.routes import mcp_platform as mcp_platform_router
from app.api.routes import mcp_registry as mcp_registry_router
from app.api.routes import agent_skills as agent_skills_router
from app.api.routes import llm as llm_router
from app.api.routes import roe as roe_router
from app.api.routes import delphi as delphi_router
from app.api.routes import ingestion as ingestion_router
from app.api.routes import graph as graph_router
from app.api.routes import reports as reports_router
from app.api.routes import pentest as pentest_router
from app.api.routes import app_structure as app_structure_router
from app.api.routes import mcp as mcp_router
from app.api.routes import prowl as prowl_router
from app.api.routes import mitre as mitre_router
from app.api.routes import llm_red_team as llm_red_team_router
from app.api.routes import detection_feedback as detection_feedback_router
from app.api.routes import detection_suppression as detection_suppression_router
from app.api.routes import recon as recon_router
from app.api.routes import workflows as workflows_router
from app.api.routes import attacks as attacks_router
from app.models.agent_palace import AgentPalaceDrawer  # noqa: F401 — palace memory table
from app.models.recon_job import ReconJob, ReconWorkerHeartbeat  # noqa: F401 — interceptor workers
from app.models.sitemap_entry import SitemapEntry  # noqa: F401 — Praetorian-style app sitemap
from app.models.agent_run_ledger import AgentRunLedger, AgentActionReceipt, AgentHypothesisCoverage  # noqa: F401 — durable agent work receipts
from app.models.agent_run_queue import AgentRunConcurrency, AgentRunQueueEntry  # noqa: F401 — f4a run queue
from app.models.agent_interception import AgentApprovalDecision, AgentJudgeUsage, AgentSessionControl, AgentUntrustedArtifact  # noqa: F401 — approval history, turbo, session rules, untrusted artifacts, judge usage
from app.models.agent_analyzer_result import AgentAnalyzerResult  # noqa: F401 — saved traffic-analyzer results (s5)
from app.models.sandbox_host_mapping import SandboxHostMapping  # noqa: F401 — operator sandbox host mappings (n2, P77)
from app.models.auth_session_revocation import AuthSessionRevocation  # noqa: F401 — revoked login sessions (s1, logout)
from app.models.agent_run_asset import AgentRunAsset  # noqa: F401 — per-run asset set (E17, f7)
from app.models.asset_scope_rule import AssetScopeRule, AgentIntegrationSettings  # noqa: F401 — asset block/allow rules, OOB pin + enrichment settings (f6)
from app.models.agent_orchestrator_chat import AgentOrchestratorChat  # noqa: F401 — orchestrator chat (E63)
from app.models.agent_run_pause import AgentRunPause, AgentSideConversation  # noqa: F401 — pause/resume, side memory (f4b)
from app.models.agent_definition import AgentDefinition, AgentDefinitionVersion, AgentToolOverride, AgentAssistant, AgentAssistantChat  # noqa: F401 — agent definitions, tool overrides, assistants (f5)
from app.models.agent_target_gate import AgentTargetExemption, AgentTargetExemptionEvent  # noqa: F401 — target-gate exemptions + history (n5)
from app.models.agent_adb import AgentAdbEndpoint  # noqa: F401 — registered ADB device endpoints (n7)
from app.models.agent_replay_history import AgentReplayHistory  # noqa: F401 — Repeater history (G3)
from app.models.agent_ghidra_job import AgentGhidraJob  # noqa: F401 — Ghidra job ownership per org
from app.models.agent_skill_library import AgentOrgSkill, AgentSkillEvent  # noqa: F401 — org skills, skill usage/gaps
from app.models.agent_custom_tool import AgentCustomTool  # noqa: F401 — admin-registered agent tools
from app.models.scopesentry_integration import ScopeSentryIntegration  # noqa: F401 — ScopeSentry connector (P13b)
from app.models.backend_log import BackendLogRecord  # noqa: F401 — optional persisted backend logs (P13b)
from app.models.sandbox_control import AgentEmergencyStop, McpContainerProfile  # noqa: F401 — emergency stop, MCP container profiles
from app.models.agent_run_objects import (  # noqa: F401 — goals, categories, templates, relations, triggers, archives
    AgentRunArchive, AgentRunArchiveSchedule, AgentRunCategory, AgentRunGoal, AgentRunRelation,
    AgentRunTemplate, AgentRunTrigger, AgentRunTriggerFire,
)
from app.models.agent_traffic_shaping import (  # noqa: F401 — P11 traffic shaping tables
    AgentRewriteRule, AgentScopeRequest, AgentSigningHook, AgentSigningHookVersion,
    AgentTrafficSettings, AgentUpstreamProxy,
)
from app.models.agent_operator_control import (  # noqa: F401 — constraints, deepen, side questions, credentials
    AgentDeepenRequest, AgentOperatorConstraint, AgentSessionCredential, AgentSideQuestion,
)
from app.models.agent_engine_memory import (  # noqa: F401 — P13a facts, graph, traces, capabilities, waivers, lessons, dreamer
    AgentCapability, AgentCoverageWaiver, AgentDreamerState, AgentFact, AgentGraphEdge,
    AgentGraphNode, AgentLessonUsage, AgentSpecialistTrace,
)
from app.models.notification_channel import NotificationChannel, NotificationDelivery  # noqa: F401 — notification channels + delivery log
from app.models.chat_bridge import ChatBridgeConfig, ChatBridgeChat, ChatApprovalMessage  # noqa: F401 — inbound chat bridge
from app.models.mcp_server_registry import McpServerRegistration  # noqa: F401 — registered MCP servers
from app.models.agent_autonomy_work import AgentAutonomyWork, AgentRunSnapshot  # noqa: F401 — scheduled continuation queue
from app.models.scoped_assessment_run import ScopedAssessmentRun  # noqa: F401 — private service capabilities
from app.models.prowl_publication import ProwlPublication  # noqa: F401 — finding idempotency
from app.models.platform_audit import PlatformAuditLog  # noqa: F401 — platform audit log
from app.models.llm_profile import LLMProfile, LLMUsage, LLMRecord  # noqa: F401 — LLM profiles, usage, records
from app.models.org_role import OrgRole  # noqa: F401 — custom roles
from app.models.saved_view import SavedView  # noqa: F401 — saved list views
from app.models.workflow import (  # noqa: F401 — ensure workflow tables are created
    Workflow,
    WorkflowVersion,
    WorkflowScript,
    WorkflowRun,
    WorkflowNodeRun,
    WorkflowArtifact,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)
_evidence_cleanup_task = None
_sandbox_selftest_task = None

# Backend log view (/admin/logs, superusers): masked in-process ring buffer.
try:
    from app.services import log_view as _log_view

    _log_view.install()
except Exception:  # never block startup on the log view
    logger.exception("Backend log view could not be installed")


async def _evidence_cleanup_loop() -> None:
    from app.services.agent.evidence_store import prune_expired_evidence

    while True:
        try:
            removed = await asyncio.to_thread(prune_expired_evidence)
            if removed:
                logger.info("Pruned %s expired agent evidence artifacts", removed)
        except Exception:
            logger.exception("Agent evidence cleanup failed")
        await asyncio.sleep(6 * 3600)

# Create database tables
Base.metadata.create_all(bind=engine)

# Create FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="""
# Judah Security - Attack Surface Management API

A comprehensive platform for discovering and managing your organization's external attack surface.

## Features

- **Asset Discovery**: Automatically discover domains, subdomains, IPs, and URLs
- **Port & Service Tracking**: Track exposed ports with port-protocol-service structure
- **Technology Fingerprinting**: Identify web technologies using Wappalyzer-style detection
- **Vulnerability Scanning**: Run Nuclei scans with configurable profiles
- **ProjectDiscovery Tools**: Integrated subfinder, httpx, dnsx, naabu, katana
- **Aegis Oracle**: OPES exploitability scoring, attack-path classification, analyst briefs
- **Multi-tenant**: Support for multiple organizations with RBAC

## Port & Service Reporting

Track and report on exposed services with structured data:
- **Format**: `port-protocol-service` (e.g., `443-tcp-https`, `22-tcp-ssh`)
- **Reports**: Distribution by port, service, risky ports summary
- **Risk Flagging**: Automatic flagging of dangerous ports
    """,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    dependencies=[Depends(enforce_route_permission)],
)

# Trust proxy headers from nginx so FastAPI knows requests arrive over HTTPS.
# Without this, Starlette generates http:// redirect Location headers (307) which
# browsers block as Mixed Content when the page is served over HTTPS.
try:
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware as _ProxyHeadersMiddleware
    app.add_middleware(_ProxyHeadersMiddleware, trusted_hosts="*")
except ImportError:
    try:
        from starlette.middleware.proxy_headers import ProxyHeadersMiddleware as _ProxyHeadersMiddleware  # type: ignore[no-redef]
        app.add_middleware(_ProxyHeadersMiddleware, trusted_hosts="*")
    except ImportError:
        pass  # Neither middleware available in this env; nginx handles SSL termination

# Register rate limiting (slowapi) — attaches the limiter + 429 handler.
register_rate_limiting(app)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=getattr(
        settings,
        "CORS_ORIGIN_REGEX",
        r"https://(.*\.)?(theforcesecurity|judahsecurity)\.io",
    ),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    # Settings GETs return an ETag that saves echo back in If-Match.
    expose_headers=["ETag"],
)


@app.exception_handler(Exception)
async def generic_error_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "An internal server error occurred."})


# Register more-specific handlers AFTER the generic one so Starlette's
# reverse-registration lookup finds these first for their exact types.
@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_error_handler(request: Request, exc: SQLAlchemyError):
    logger.error("Database error on %s: %s", request.url.path, exc)
    return JSONResponse(status_code=500, content={"detail": "A database error occurred."})


# Include routers
app.include_router(auth.router, prefix=settings.API_PREFIX)
app.include_router(users.router, prefix=settings.API_PREFIX)
app.include_router(organizations.router, prefix=settings.API_PREFIX)
app.include_router(assets.router, prefix=settings.API_PREFIX)
app.include_router(vulnerabilities.router, prefix=settings.API_PREFIX)
app.include_router(finding_evidence_router.router, prefix=settings.API_PREFIX)
app.include_router(report_review_router.router, prefix=settings.API_PREFIX)
app.include_router(business_apps_router.router, prefix=settings.API_PREFIX)
app.include_router(scans.router, prefix=settings.API_PREFIX)
app.include_router(discovery.router, prefix=settings.API_PREFIX)
app.include_router(nuclei.router, prefix=settings.API_PREFIX)
app.include_router(ports.router, prefix=settings.API_PREFIX)
app.include_router(screenshots.router, prefix=settings.API_PREFIX)
app.include_router(external_discovery.router, prefix=settings.API_PREFIX)
app.include_router(waybackurls.router, prefix=settings.API_PREFIX)
app.include_router(netblocks.router, prefix=settings.API_PREFIX)
app.include_router(labels.router, prefix=settings.API_PREFIX)
app.include_router(scan_schedules.router, prefix=settings.API_PREFIX)
app.include_router(scan_profiles.router, prefix=settings.API_PREFIX)
app.include_router(tools.router, prefix=settings.API_PREFIX)
app.include_router(sni_discovery.router, prefix=settings.API_PREFIX)
app.include_router(scan_config.router, prefix=settings.API_PREFIX)
app.include_router(acquisitions.router, prefix=settings.API_PREFIX)
app.include_router(oracle.router, prefix=settings.API_PREFIX)
app.include_router(agent.router, prefix=settings.API_PREFIX)
app.include_router(integrations.router, prefix=settings.API_PREFIX)
app.include_router(scoring_router.router, prefix=settings.API_PREFIX)
app.include_router(posture_router.router, prefix=settings.API_PREFIX)
app.include_router(threat_intel_router.router, prefix=settings.API_PREFIX)
app.include_router(custom_templates_router.router, prefix=settings.API_PREFIX)
app.include_router(remediation_router.router, prefix=settings.API_PREFIX)
app.include_router(exceptions_router.router, prefix=settings.API_PREFIX)
app.include_router(github_secrets_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_knowledge_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_confirmations_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_interception_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_run_insights_router.router, prefix=settings.API_PREFIX)
app.include_router(sandbox_host_mappings_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_run_queue_router.router, prefix=settings.API_PREFIX)
app.include_router(asset_scope_rules_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_integrations_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_run_work_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_orchestrator_chat_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_definitions_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_assistants_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_reporter_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_target_gate_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_adb_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_waf_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_skill_library_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_custom_tools_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_prompts_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_workspace_router.router, prefix=settings.API_PREFIX)
app.include_router(asset_imports_router.router, prefix=settings.API_PREFIX)
app.include_router(scopesentry_router.router, prefix=settings.API_PREFIX)
app.include_router(admin_logs_router.router, prefix=settings.API_PREFIX)
app.include_router(admin_key_rotation_router.router, prefix=settings.API_PREFIX)
app.include_router(system_updates_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_tool_stats_router.router, prefix=settings.API_PREFIX)
app.include_router(sandbox_control_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_runs_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_traffic_shaping_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_scope_pins_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_traffic_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_run_control_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_shared_browser_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_shared_browser_router.ws_router, prefix=settings.API_PREFIX)
app.include_router(agent_engine_memory_router.router, prefix=settings.API_PREFIX)
app.include_router(notification_channels_router.router, prefix=settings.API_PREFIX)
app.include_router(mcp_platform_router.router, prefix=settings.API_PREFIX)
app.include_router(mcp_registry_router.router, prefix=settings.API_PREFIX)
app.include_router(agent_skills_router.router, prefix=settings.API_PREFIX)
app.include_router(llm_router.router, prefix=settings.API_PREFIX)
app.include_router(roe_router.router, prefix=settings.API_PREFIX)
app.include_router(delphi_router.router, prefix=settings.API_PREFIX)
app.include_router(ingestion_router.router, prefix=settings.API_PREFIX)
app.include_router(recon_router.router, prefix=settings.API_PREFIX)
app.include_router(graph_router.router, prefix=settings.API_PREFIX)
app.include_router(reports_router.router, prefix=settings.API_PREFIX)
app.include_router(pentest_router.router, prefix=settings.API_PREFIX)
app.include_router(app_structure_router.router, prefix=settings.API_PREFIX)
app.include_router(mcp_router.router, prefix=settings.API_PREFIX)
app.include_router(prowl_router.router, prefix=settings.API_PREFIX)
from app.api.routes import audit as audit_router
app.include_router(audit_router.router, prefix=settings.API_PREFIX)
from app.api.routes import roles as roles_router
app.include_router(roles_router.router, prefix=settings.API_PREFIX)
from app.api.routes import asset_inventory as asset_inventory_router
app.include_router(asset_inventory_router.router, prefix=settings.API_PREFIX)
app.include_router(mitre_router.router, prefix=settings.API_PREFIX)
app.include_router(llm_red_team_router.router, prefix=settings.API_PREFIX)
app.include_router(detection_feedback_router.router, prefix=settings.API_PREFIX)
app.include_router(detection_suppression_router.router, prefix=settings.API_PREFIX)
app.include_router(workflows_router.router, prefix=settings.API_PREFIX)
app.include_router(attacks_router.router, prefix=settings.API_PREFIX)


# ── Scoring pipeline lifecycle ────────────────────────────────────────────────
# The pipeline must start AFTER all models are imported (Base.metadata.create_all
# runs above) so SQLAlchemy event hooks see the fully-loaded Vulnerability class.

@app.on_event("startup")
def start_scoring_pipeline() -> None:
    """
    Start the universal vulnerability scoring pipeline on application startup.

    Registers SQLAlchemy event hooks so every new Vulnerability is automatically
    scored — regardless of which scanner, API path, or service created it.
    Then starts the worker thread pool to drain the queue.
    """
    try:
        from app.services.scoring_pipeline import register_hooks, get_scoring_pipeline
        # Register hooks first (attaches to SQLAlchemy class-level events)
        register_hooks()
        # Then start workers so the queue is drained as soon as items arrive
        get_scoring_pipeline().start()
        logger.info("Scoring pipeline started and hooks registered")
    except Exception as exc:
        # Pipeline failure must never prevent the API from starting — findings
        # can still be created; scoring will be unavailable until next restart.
        logger.error("Scoring pipeline failed to start: %s", exc, exc_info=True)


@app.on_event("shutdown")
def stop_scoring_pipeline() -> None:
    """Drain the queue and stop worker threads on graceful shutdown."""
    try:
        from app.services.scoring_pipeline import get_scoring_pipeline
        get_scoring_pipeline().stop(timeout=15.0)
    except Exception as exc:
        logger.warning("Scoring pipeline stop error: %s", exc)


@app.get("/")
def root():
    """Root endpoint."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "description": "Attack Surface Management API with Nuclei Integration",
        "docs": "/api/docs"
    }


@app.get("/health")
def health_check():
    """Health check endpoint for container orchestration."""
    return {"status": "healthy"}


@app.get("/api/v1")
def api_info():
    """API information endpoint."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "endpoints": {
            "auth": f"{settings.API_PREFIX}/auth",
            "users": f"{settings.API_PREFIX}/users",
            "organizations": f"{settings.API_PREFIX}/organizations",
            "assets": f"{settings.API_PREFIX}/assets",
            "ports": f"{settings.API_PREFIX}/ports",
            "vulnerabilities": f"{settings.API_PREFIX}/vulnerabilities",
            "scans": f"{settings.API_PREFIX}/scans",
            "discovery": f"{settings.API_PREFIX}/discovery",
            "nuclei": f"{settings.API_PREFIX}/nuclei",
            "screenshots": f"{settings.API_PREFIX}/screenshots",
            "external_discovery": f"{settings.API_PREFIX}/external-discovery",
            "oracle": f"{settings.API_PREFIX}/oracle",
        },
    }


_stalled_run_task = None
_notification_task = None
_chat_bridge_task = None
_run_trigger_task = None
_archive_schedule_task = None
_run_queue_task = None
_dreamer_task = None
_scopesentry_sync_task = None
_schedule_scope_check_task = None
_legacy_scope_check_task = None


async def _stalled_run_loop():
    """Close agent runs whose process died (no activity), now and every 5 minutes."""
    from app.services.agent.action_ledger import close_stalled_runs

    while True:
        try:
            closed = await asyncio.to_thread(close_stalled_runs)
            if closed:
                logger.warning("Closed %d agent run(s) that stopped responding", len(closed))
        except Exception:
            logger.debug("stalled run check failed", exc_info=True)
        await asyncio.sleep(300)


_secret_check_task = None


@app.on_event("startup")
async def startup_event():
    """Run on application startup."""
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    logger.info("API documentation available at /api/docs")

    # Apply Oracle schema migrations so the Go service's tables exist
    apply_oracle_migrations()
    apply_scan_profile_migrations()
    apply_agent_ledger_migrations()
    apply_rbac_migrations()
    apply_integration_asset_migrations()

    # Check ProjectDiscovery tools installation
    from app.services.nuclei_service import NucleiService
    from app.services.projectdiscovery_service import ProjectDiscoveryService

    nuclei_svc = NucleiService()
    pd_tools = ProjectDiscoveryService()

    if nuclei_svc.check_installation():
        logger.info("✓ Nuclei is installed")
    else:
        logger.warning("✗ Nuclei is not installed - vulnerability scanning unavailable")

    tools_status = pd_tools.check_tools()
    for tool, installed in tools_status.items():
        if installed:
            logger.info(f"✓ {tool} is installed")
        else:
            logger.warning(f"✗ {tool} is not installed")

    # Check EyeWitness installation
    from app.services.eyewitness_service import get_eyewitness_service
    eyewitness = get_eyewitness_service()
    ew_status = eyewitness.check_installation()
    if ew_status["installed"]:
        logger.info("✓ EyeWitness is installed")
    else:
        logger.warning(f"✗ EyeWitness is not installed: {ew_status.get('error', '')}")

    ensure_default_admin()
    ensure_default_scan_profiles()
    # q4 (P66): read-only scan for stored secrets no configured key opens.
    # Off the event loop; startup waits for it only in strict mode, where an
    # unreadable value stops startup.
    if getattr(settings, "STARTUP_SECRET_CHECK", True):
        from app.services.secret_startup_check import run_on_startup as _secret_check

        global _secret_check_task
        if getattr(settings, "STARTUP_SECRET_CHECK_STRICT", False):
            await _secret_check(strict=True)
        else:
            _secret_check_task = asyncio.create_task(_secret_check(strict=False))
    # m3: flag (never delete) scan schedules whose targets are outside their
    # organization's approved scope; off the event loop.
    if getattr(settings, "SCAN_SCHEDULE_SCOPE_STARTUP_CHECK", True):
        from app.services.schedule_scope import run_startup_check

        global _schedule_scope_check_task
        _schedule_scope_check_task = asyncio.create_task(asyncio.to_thread(run_startup_check))
    # s4: assets tldfinder (before m3) or the Android ingest (before q3)
    # created in scope for hosts outside the organization's scope are marked
    # out of scope (never deleted, audited, once per asset); off the event loop.
    if getattr(settings, "LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK", True):
        from app.services.legacy_scope_recheck import run_startup_check as _legacy_scope_check

        global _legacy_scope_check_task
        _legacy_scope_check_task = asyncio.create_task(asyncio.to_thread(_legacy_scope_check))
    # G1: cross-process coordination (Redis when configured; a no-op in memory mode).
    from app.services import coordination

    coordination.start(asyncio.get_running_loop())
    # Agent checkpoint tables (AGENT_CHECKPOINTER=postgres). A no-op with the
    # default "memory"; a Postgres failure is logged and falls back to memory.
    from app.services.agent.checkpointer import init_checkpointer
    await init_checkpointer()
    global _evidence_cleanup_task, _stalled_run_task, _notification_task, _chat_bridge_task, _run_trigger_task
    global _archive_schedule_task, _run_queue_task
    global _dreamer_task, _scopesentry_sync_task
    _evidence_cleanup_task = asyncio.create_task(_evidence_cleanup_loop())
    if getattr(settings, "AGENT_DREAMER", False):
        from app.services.agent.dreamer import dreamer_loop

        _dreamer_task = asyncio.create_task(dreamer_loop())
    _stalled_run_task = asyncio.create_task(_stalled_run_loop())
    if settings.NOTIFICATION_CHANNELS_ENABLED:
        from app.services.notification_service import delivery_loop

        _notification_task = asyncio.create_task(delivery_loop())
    if settings.CHAT_BRIDGE_ENABLED:
        from app.services.chat_bridge import bridge_loop

        _chat_bridge_task = asyncio.create_task(bridge_loop())
    # Isolation self-test of the probe runner (isolated mode only): logged
    # loudly on failure, shown in GET /admin/sandbox/health.
    from app.services.agent.custom_probe import custom_probe_mode

    if settings.AGENT_SANDBOX_SELFTEST_ON_STARTUP and custom_probe_mode() == "isolated":
        from app.services.agent.sandbox_selftest import run_on_startup

        global _sandbox_selftest_task
        _sandbox_selftest_task = asyncio.create_task(run_on_startup())
    # d4: per-rule rewrite hit counts / last errors are flushed to the rows.
    from app.services.agent.traffic_shaping_store import start_stats_flusher

    start_stats_flusher()
    if settings.AGENT_RUN_TRIGGERS_ENABLED:
        from app.services.agent.run_triggers import trigger_loop

        _run_trigger_task = asyncio.create_task(trigger_loop())
    if getattr(settings, "SCOPESENTRY_SCHEDULED_SYNC", False):
        from app.services.scopesentry_scheduler import sync_loop

        _scopesentry_sync_task = asyncio.create_task(
            sync_loop(settings.SCOPESENTRY_SCHEDULED_SYNC_TICK_SECONDS))
    if settings.AGENT_RUN_QUEUE_WORKER:
        from app.services.agent.run_queue import queue_loop

        _run_queue_task = asyncio.create_task(queue_loop())
    if settings.AGENT_RUN_ARCHIVE_SCHEDULER:
        from app.services.agent.run_archive_schedule import schedule_loop

        _archive_schedule_task = asyncio.create_task(
            schedule_loop(settings.AGENT_RUN_ARCHIVE_SCHEDULER_INTERVAL_SECONDS))


@app.on_event("shutdown")
async def shutdown_event():
    """Run on application shutdown."""
    if _evidence_cleanup_task is not None:
        _evidence_cleanup_task.cancel()
    from app.services.agent.checkpointer import close_checkpointer
    await close_checkpointer()
    if _stalled_run_task is not None:
        _stalled_run_task.cancel()
    for task in (_notification_task, _chat_bridge_task, _sandbox_selftest_task, _run_trigger_task, _dreamer_task,
                 _archive_schedule_task, _scopesentry_sync_task, _run_queue_task):
        if task is not None:
            task.cancel()
    try:
        from app.services.agent.shared_browser import close_all as close_shared_browsers
        await close_shared_browsers()
    except Exception:
        logger.debug("shared browser shutdown failed", exc_info=True)
    try:
        from app.services import coordination

        coordination.shutdown()
    except Exception:
        logger.debug("coordination shutdown failed", exc_info=True)
    logger.info("Shutting down application")


def apply_integration_asset_migrations():
    """Apply source membership and finding lookup changes to existing databases."""
    from sqlalchemy import text

    with engine.begin() as conn:
        conn.execute(text(
            "ALTER TABLE crowdstrike_asset_links "
            "ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE"
        ))
    if engine.dialect.name == "postgresql":
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vulnerabilities_asset_detected_by "
                "ON vulnerabilities (asset_id, detected_by)"
            ))


def apply_oracle_migrations():
    """Ensure the oracle schema and its tables exist with the correct structure.

    Uses CREATE TABLE IF NOT EXISTS so it is safe to run on every startup.
    Column names and types exactly match what the Go aegis-oracle service
    reads/writes (see aegis-oracle/internal/store/pg/store.go).
    """
    from sqlalchemy import text

    # Each statement is run independently so one failure does not block others.
    ddl_statements = [
        "CREATE SCHEMA IF NOT EXISTS oracle",

        # Raw ingest tables
        """CREATE TABLE IF NOT EXISTS oracle.raw_cvelistv5 (
            cve_id     text        NOT NULL,
            fetched_at timestamptz NOT NULL DEFAULT now(),
            payload    jsonb       NOT NULL,
            PRIMARY KEY (cve_id, fetched_at)
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.raw_nvd (
            cve_id     text        NOT NULL,
            fetched_at timestamptz NOT NULL DEFAULT now(),
            payload    jsonb       NOT NULL,
            PRIMARY KEY (cve_id, fetched_at)
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.raw_osv (
            osv_id     text        NOT NULL,
            cve_id     text,
            fetched_at timestamptz NOT NULL DEFAULT now(),
            payload    jsonb       NOT NULL,
            PRIMARY KEY (osv_id, fetched_at)
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_raw_osv_cve_idx ON oracle.raw_osv (cve_id) WHERE cve_id IS NOT NULL",
        """CREATE TABLE IF NOT EXISTS oracle.raw_epss (
            cve_id     text         NOT NULL,
            scored_on  date         NOT NULL,
            score      numeric(5,4) NOT NULL,
            percentile numeric(5,4) NOT NULL,
            PRIMARY KEY (cve_id, scored_on)
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.raw_kev (
            cve_id          text PRIMARY KEY,
            added_on        date NOT NULL DEFAULT CURRENT_DATE,
            vendor          text,
            product         text,
            required_action text,
            ransomware_use  boolean,
            fetched_at      timestamptz NOT NULL DEFAULT now()
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.raw_pocs (
            cve_id     text        NOT NULL,
            source     text        NOT NULL,
            url        text        NOT NULL,
            title      text,
            stars      int,
            pushed_at  timestamptz,
            fetched_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (cve_id, source, url)
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.raw_hackerone_reports (
            report_id    text PRIMARY KEY,
            cve_id       text,
            url          text NOT NULL,
            title        text,
            cvss_vector  text,
            cvss_score   numeric(3,1),
            severity     text,
            reporter     text,
            team         text,
            disclosed_at timestamptz,
            body_text    text,
            fetched_at   timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_raw_hackerone_cve_idx ON oracle.raw_hackerone_reports (cve_id) WHERE cve_id IS NOT NULL",

        # Canonical CVE table — column names must match store.go SELECT/INSERT
        """CREATE TABLE IF NOT EXISTS oracle.cves (
            cve_id               text PRIMARY KEY,
            published_at         timestamptz NOT NULL DEFAULT now(),
            modified_at          timestamptz NOT NULL DEFAULT now(),
            description          text NOT NULL DEFAULT '',
            cwes                 text[] NOT NULL DEFAULT '{}',
            cpes                 jsonb NOT NULL DEFAULT '[]',
            cvss_vectors         jsonb NOT NULL DEFAULT '[]',
            reference_urls       text[] NOT NULL DEFAULT '{}',
            epss_score           numeric(5,4),
            epss_percentile      numeric(5,4),
            in_kev               boolean NOT NULL DEFAULT false,
            kev_added_on         date,
            nuclei_template      text,
            poc_count            int NOT NULL DEFAULT 0,
            primary_source       text NOT NULL DEFAULT 'cve.org',
            adp_enrichment       jsonb,
            ghsa_id              text,
            osv_ids              text[] NOT NULL DEFAULT '{}',
            source_versions      jsonb NOT NULL DEFAULT '{}',
            intrinsic_input_hash text,
            updated_at           timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_cves_modified_at_idx ON oracle.cves (modified_at DESC)",
        "CREATE INDEX IF NOT EXISTS oracle_cves_kev_idx ON oracle.cves (in_kev) WHERE in_kev",
        "CREATE INDEX IF NOT EXISTS oracle_cves_epss_high_idx ON oracle.cves (epss_score DESC) WHERE epss_score > 0.5",

        """CREATE TABLE IF NOT EXISTS oracle.reference_content (
            url           text PRIMARY KEY,
            cve_ids       text[] NOT NULL DEFAULT '{}',
            source_kind   text NOT NULL DEFAULT '',
            content_text  text,
            content_hash  text NOT NULL DEFAULT '',
            http_status   int,
            fetched_at    timestamptz NOT NULL DEFAULT now(),
            fetch_error   text
        )""",

        """CREATE TABLE IF NOT EXISTS oracle.exploitation_observations (
            cve_id        text NOT NULL,
            source        text NOT NULL,
            first_seen_at timestamptz NOT NULL DEFAULT now(),
            evidence_url  text,
            notes         text,
            PRIMARY KEY (cve_id, source)
        )""",

        # Phase A intrinsic analyses
        """CREATE TABLE IF NOT EXISTS oracle.cve_intrinsic_analyses (
            cve_id                text NOT NULL,
            input_hash            text NOT NULL,
            prompt_version        text NOT NULL,
            llm_provider          text NOT NULL DEFAULT '',
            llm_model             text NOT NULL DEFAULT '',
            remote_triggerability text NOT NULL DEFAULT '',
            exploit_complexity    text NOT NULL DEFAULT '',
            attacker_capability   text NOT NULL DEFAULT '',
            preconditions         jsonb NOT NULL DEFAULT '[]',
            cvss_reconciliation   jsonb NOT NULL DEFAULT '{}',
            attack_chain_summary  text NOT NULL DEFAULT '',
            detection_signals     jsonb NOT NULL DEFAULT '[]',
            rationale             text NOT NULL DEFAULT '',
            confidence            text NOT NULL DEFAULT '',
            intrinsic_context     jsonb NOT NULL DEFAULT '{}',
            token_usage           jsonb,
            cost_usd              numeric(8,4),
            created_at            timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (cve_id, input_hash, prompt_version)
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_cve_intrinsic_latest_idx ON oracle.cve_intrinsic_analyses (cve_id, created_at DESC)",

        # Knowledge base
        """CREATE TABLE IF NOT EXISTS oracle.cwe_profiles (
            cwe_id             text PRIMARY KEY,
            name               text NOT NULL DEFAULT '',
            abstraction        text NOT NULL DEFAULT '',
            parent_cwes        text[] NOT NULL DEFAULT '{}',
            exploit_archetypes jsonb NOT NULL DEFAULT '[]',
            ecosystem_notes    jsonb NOT NULL DEFAULT '{}',
            framework_notes    jsonb NOT NULL DEFAULT '{}',
            detection_signals  jsonb NOT NULL DEFAULT '[]',
            curator_notes      text,
            source_refs        text[] NOT NULL DEFAULT '{}',
            last_reviewed_at   timestamptz,
            reviewed_by        text,
            yaml_hash          text NOT NULL DEFAULT '',
            loaded_at          timestamptz NOT NULL DEFAULT now()
        )""",
        """CREATE TABLE IF NOT EXISTS oracle.dev_patterns (
            pattern_id            text PRIMARY KEY,
            cwe_ids               text[] NOT NULL DEFAULT '{}',
            ecosystem             text NOT NULL DEFAULT '',
            framework             text,
            library               text,
            pattern_name          text NOT NULL DEFAULT '',
            summary               text NOT NULL DEFAULT '',
            exploit_preconditions jsonb NOT NULL DEFAULT '[]',
            code_indicators       text[] NOT NULL DEFAULT '{}',
            config_indicators     text[] NOT NULL DEFAULT '{}',
            runtime_indicators    text[] NOT NULL DEFAULT '{}',
            attacker_capability   text NOT NULL DEFAULT '',
            remote_triggerability text NOT NULL DEFAULT '',
            vulnerable_example    text,
            secure_example        text,
            remediation_summary   text NOT NULL DEFAULT '',
            references_           text[] NOT NULL DEFAULT '{}',
            related_cves          text[] NOT NULL DEFAULT '{}',
            curator               text NOT NULL DEFAULT '',
            reviewed_at           timestamptz NOT NULL DEFAULT now(),
            yaml_hash             text NOT NULL DEFAULT '',
            loaded_at             timestamptz NOT NULL DEFAULT now()
        )""",

        # Assets
        """CREATE TABLE IF NOT EXISTS oracle.assets (
            asset_id     text PRIMARY KEY,
            tenant_id    text,
            hostname     text,
            ip           inet,
            open_ports   int[] NOT NULL DEFAULT '{}',
            signals      jsonb NOT NULL DEFAULT '{}',
            signals_hash text NOT NULL DEFAULT '',
            criticality  text NOT NULL DEFAULT 'unknown',
            exposure     text NOT NULL DEFAULT 'unknown',
            source       text NOT NULL DEFAULT 'asm',
            updated_at   timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_assets_signals_gin ON oracle.assets USING gin (signals jsonb_path_ops)",

        # Findings (Phase B output)
        """CREATE TABLE IF NOT EXISTS oracle.findings (
            finding_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            cve_id                  text NOT NULL,
            asset_id                text NOT NULL,
            intrinsic_input_hash    text NOT NULL DEFAULT '',
            asset_signals_hash      text NOT NULL DEFAULT '',
            evaluator_version       text NOT NULL DEFAULT '',
            preconditions_evaluated jsonb NOT NULL DEFAULT '[]',
            opes_score              numeric(3,1) NOT NULL DEFAULT 0,
            opes_category           text NOT NULL DEFAULT 'informational',
            opes_label              text NOT NULL DEFAULT '',
            opes_components         jsonb NOT NULL DEFAULT '{}',
            opes_top_contributors   jsonb NOT NULL DEFAULT '[]',
            opes_dampener           text,
            opes_override           text,
            confidence              text NOT NULL DEFAULT 'low',
            priority_rationale      text NOT NULL DEFAULT '',
            recommendation_text     text NOT NULL DEFAULT '',
            cvss_reconciliation     jsonb,
            analyst_brief           jsonb,
            contextual_assessment   jsonb NOT NULL DEFAULT '{}',
            status                  text NOT NULL DEFAULT 'open',
            superseded_by           uuid,
            created_at              timestamptz NOT NULL DEFAULT now(),
            updated_at              timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX IF NOT EXISTS oracle_findings_open_priority_idx ON oracle.findings (opes_category, created_at DESC) WHERE status = 'open'",
        "CREATE INDEX IF NOT EXISTS oracle_findings_asset_open_idx ON oracle.findings (asset_id) WHERE status = 'open'",
        "CREATE INDEX IF NOT EXISTS oracle_findings_cve_idx ON oracle.findings (cve_id)",
        "ALTER TABLE oracle.cve_intrinsic_analyses ADD COLUMN IF NOT EXISTS intrinsic_context jsonb NOT NULL DEFAULT '{}'",
        "ALTER TABLE oracle.findings ADD COLUMN IF NOT EXISTS contextual_assessment jsonb NOT NULL DEFAULT '{}'",

        # Verification tasks
        """CREATE TABLE IF NOT EXISTS oracle.verification_tasks (
            task_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            finding_id           uuid NOT NULL,
            precondition_id      text NOT NULL DEFAULT '',
            task_kind            text NOT NULL DEFAULT 'manual',
            command              text,
            expected_signal_path text NOT NULL DEFAULT '',
            expected_match       text,
            external_ref         text,
            status               text NOT NULL DEFAULT 'open',
            resolution_notes     text,
            signal_value         text,
            created_at           timestamptz NOT NULL DEFAULT now(),
            resolved_at          timestamptz
        )""",

        # Module state
        """CREATE TABLE IF NOT EXISTS oracle.module_state (
            module_name text NOT NULL,
            key         text NOT NULL,
            value       jsonb NOT NULL DEFAULT '{}',
            updated_at  timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (module_name, key)
        )""",

        # ── Oracle enrichment columns on the ASM vulnerabilities table ───────
        # Promoted from metadata_["oracle"] JSON for efficient querying/sorting.
        # Each statement uses ADD COLUMN IF NOT EXISTS so it's safe to re-run.
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS detection_confidence   VARCHAR(50) DEFAULT 'unknown'",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS verification_level     VARCHAR(30)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_verification_level ON vulnerabilities (verification_level)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS report_state           VARCHAR(20)",
        "CREATE INDEX IF NOT EXISTS ix_vulnerabilities_report_state ON vulnerabilities (report_state)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_opes_score      FLOAT",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_opes_category   VARCHAR(50)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_opes_label      VARCHAR(100)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_opes_confidence VARCHAR(20)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_attack_path     VARCHAR(100)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_lateral_mvmt    VARCHAR(50)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_mode            VARCHAR(30)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_enriched_at     TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_analysis_status VARCHAR(30)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS oracle_finding_id      VARCHAR(100)",
        "ALTER TABLE custom_nuclei_templates ADD COLUMN IF NOT EXISTS content_digest VARCHAR(64)",
        "ALTER TABLE custom_nuclei_templates ADD COLUMN IF NOT EXISTS released_at TIMESTAMP",
        "ALTER TABLE custom_nuclei_templates ADD COLUMN IF NOT EXISTS enabled_at TIMESTAMP",
        "CREATE INDEX IF NOT EXISTS ix_vuln_oracle_opes_score    ON vulnerabilities (oracle_opes_score)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_oracle_opes_category ON vulnerabilities (oracle_opes_category)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_oracle_mode          ON vulnerabilities (oracle_mode)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_oracle_enriched_at   ON vulnerabilities (oracle_enriched_at)",

        # ── Severity evaluation (Likelihood × Impact) on findings ─────────────
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_business_impact INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_network_location INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_vulnerability_severity INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_skill_level INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_ease_of_discovery INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_ease_of_exploit INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_awareness INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_exploit_realism VARCHAR(20)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_score FLOAT",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_level VARCHAR(20)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_status VARCHAR(20)",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_pending INTEGER",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_evaluated_at TIMESTAMP",
        # Existing findings start dirty, so the severity worker backfills them.
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_dirty BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_dirty_at TIMESTAMP",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS sev_intel_sig VARCHAR(16)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_sev_dirty ON vulnerabilities (sev_dirty) WHERE sev_dirty",
        "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS business_app_id INTEGER REFERENCES business_applications(id) ON DELETE SET NULL",
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS business_app_id INTEGER REFERENCES business_applications(id) ON DELETE SET NULL",
        "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS risk_weight_defaults JSON",
        "CREATE INDEX IF NOT EXISTS ix_vuln_sev_score  ON vulnerabilities (sev_score)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_sev_level  ON vulnerabilities (sev_level)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_sev_status ON vulnerabilities (sev_status)",
        "CREATE INDEX IF NOT EXISTS ix_vuln_business_app ON vulnerabilities (business_app_id)",
        "CREATE INDEX IF NOT EXISTS ix_assets_business_app ON assets (business_app_id)",

        # ── Jira integration schema migrations ────────────────────────────────
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS auto_create_enabled       BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS auto_create_min_severity  VARCHAR(20) DEFAULT 'high'",
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS open_to_close_transitions JSONB DEFAULT '[]'",
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS close_to_open_transitions JSONB DEFAULT '[]'",
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS close_custom_fields       JSONB DEFAULT '{}'",
        "ALTER TABLE jira_integrations ADD COLUMN IF NOT EXISTS reopen_custom_fields      JSONB DEFAULT '{}'",
        "ALTER TABLE jira_tickets ADD COLUMN IF NOT EXISTS jira_status      VARCHAR(100)",
        "ALTER TABLE jira_tickets ADD COLUMN IF NOT EXISTS jira_assignee    VARCHAR(255)",
        "ALTER TABLE jira_tickets ADD COLUMN IF NOT EXISTS is_associated    BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE jira_tickets ADD COLUMN IF NOT EXISTS disconnected_at  TIMESTAMP WITH TIME ZONE",

        # ── ServiceNow bidirectional sync + close validation ──────────────────
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS sync_enabled              BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS table_name                VARCHAR(100) NOT NULL DEFAULT 'incident'",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS close_state               VARCHAR(50) NOT NULL DEFAULT '6'",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS reopen_state              VARCHAR(50) NOT NULL DEFAULT '2'",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS remote_closed_states      JSONB DEFAULT '[\"6\", \"7\"]'",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS validate_on_remote_close  BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS accept_close_as           VARCHAR(30) NOT NULL DEFAULT 'resolved'",
        "ALTER TABLE servicenow_integrations ADD COLUMN IF NOT EXISTS last_pull_at              TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS snow_state                     VARCHAR(50)",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS snow_state_label               VARCHAR(100)",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS last_synced_at                 TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS pending_close_validation       BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS pending_close_validation_id    INTEGER",
        "ALTER TABLE servicenow_deliveries ADD COLUMN IF NOT EXISTS last_close_validation_verdict  VARCHAR(50)",

        # ── Censys ASM integration schema migrations ──────────────────────────
        "ALTER TABLE censys_asm_integrations ADD COLUMN IF NOT EXISTS continuous_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE censys_asm_integrations ADD COLUMN IF NOT EXISTS sync_interval_minutes   INTEGER NOT NULL DEFAULT 360",

        # ── Panorama integration — config export / air-gapped mode ────────────
        "ALTER TABLE panorama_integrations ADD COLUMN IF NOT EXISTS connection_mode     VARCHAR(32) NOT NULL DEFAULT 'api'",
        "ALTER TABLE panorama_integrations ADD COLUMN IF NOT EXISTS export_file_path     TEXT",
        "ALTER TABLE panorama_integrations ADD COLUMN IF NOT EXISTS export_filename      VARCHAR(512)",
        "ALTER TABLE panorama_integrations ADD COLUMN IF NOT EXISTS export_file_size     INTEGER",
        "ALTER TABLE panorama_integrations ADD COLUMN IF NOT EXISTS export_uploaded_at   TIMESTAMP",
        "ALTER TABLE panorama_integrations ALTER COLUMN panorama_host DROP NOT NULL",
        "ALTER TABLE panorama_integrations ALTER COLUMN api_key_encrypted DROP NOT NULL",

        # ── Forced password reset for admin-provisioned accounts ──────────────
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE",
        # ── Session revocation (s1): per-user token version ───────────────────
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0",

        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS engagement_replay JSONB DEFAULT '[]'",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS token_usage JSONB",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS llm_chain JSONB",
        # n4-llm-profile-extras: per-profile extra request body (P54) and the
        # refusal-posture probe result (P55).
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS extra_body TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS posture_status VARCHAR(16) NOT NULL DEFAULT 'unknown'",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS posture_checked_at TIMESTAMP",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS posture_result JSON",
        # f6: per-profile shared rate limit and reasoning controls.
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS rate_per_second DOUBLE PRECISION",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS rate_per_minute INTEGER",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS thinking_budget_tokens INTEGER",
        "ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS reasoning_effort VARCHAR(16)",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS category_id INTEGER",
        "ALTER TABLE agent_conversations ADD COLUMN IF NOT EXISTS archived_at TIMESTAMP",
        "ALTER TABLE agent_run_archives ADD COLUMN IF NOT EXISTS hold BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE agent_run_archive_schedules ADD COLUMN IF NOT EXISTS retention_days INTEGER NOT NULL DEFAULT 0",
        # m3: scan schedules record the organization-scope check of their targets.
        "ALTER TABLE scan_schedules ADD COLUMN IF NOT EXISTS scope_status VARCHAR(32)",
        "ALTER TABLE scan_schedules ADD COLUMN IF NOT EXISTS scope_refusals JSON",
        "ALTER TABLE scan_schedules ADD COLUMN IF NOT EXISTS scope_checked_at TIMESTAMP",
        # d2: run goals carry their asset scope and a decomposition warning.
        "ALTER TABLE agent_run_goals ADD COLUMN IF NOT EXISTS scope JSONB",
        "ALTER TABLE agent_run_goals ADD COLUMN IF NOT EXISTS warning TEXT",
        # d3-platform-depth: notification filters / rate limit / digest, trigger
        # conditions and concurrency, chat bridge config version binding.
        "ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS filters JSON",
        "ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS rate_limit_count INTEGER DEFAULT 0",
        "ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS rate_limit_window_seconds INTEGER DEFAULT 3600",
        "ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS digest_mode VARCHAR(10) DEFAULT 'off'",
        "ALTER TABLE notification_deliveries ADD COLUMN IF NOT EXISTS digest_id INTEGER",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS interval_minutes INTEGER",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS jitter_seconds INTEGER DEFAULT 0",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS next_due_at TIMESTAMP",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS target VARCHAR(512)",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS tool_names JSON",
        "ALTER TABLE agent_run_triggers ADD COLUMN IF NOT EXISTS concurrency_policy VARCHAR(16) DEFAULT 'parallel'",
        "ALTER TABLE chat_bridge_configs ADD COLUMN IF NOT EXISTS config_version INTEGER DEFAULT 1",
        "ALTER TABLE chat_approval_messages ADD COLUMN IF NOT EXISTS config_version INTEGER",
        # f4b: async side questions (request id, idempotency, stream seq, target).
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS request_id VARCHAR(40)",
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS client_request_id VARCHAR(64)",
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS target VARCHAR(120)",
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS seq INTEGER DEFAULT 0",
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS generation INTEGER DEFAULT 0",
        "ALTER TABLE agent_side_questions ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP",
        "ALTER TABLE scopesentry_integrations ADD COLUMN IF NOT EXISTS sync_interval_minutes INTEGER",
        "ALTER TABLE scopesentry_integrations ADD COLUMN IF NOT EXISTS next_sync_at TIMESTAMP",
        "ALTER TABLE scopesentry_integrations ADD COLUMN IF NOT EXISTS sync_lease_owner VARCHAR(64)",
        "ALTER TABLE scopesentry_integrations ADD COLUMN IF NOT EXISTS sync_lease_until TIMESTAMP",
        "ALTER TABLE agent_traffic_settings ADD COLUMN IF NOT EXISTS llm_egress_proxy_id INTEGER",
        "ALTER TABLE agent_scope_requests ADD COLUMN IF NOT EXISTS revoked_by VARCHAR(200)",
        "ALTER TABLE agent_scope_requests ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP",
        "ALTER TABLE agent_scope_requests ADD COLUMN IF NOT EXISTS revoke_note TEXT",
        "ALTER TABLE agent_traffic_settings ADD COLUMN IF NOT EXISTS egress_profile VARCHAR(32)",
        "ALTER TABLE agent_traffic_settings ADD COLUMN IF NOT EXISTS full_body_max_bytes INTEGER",
        "ALTER TABLE agent_traffic_settings ADD COLUMN IF NOT EXISTS tcp_capture_bytes INTEGER",
        "ALTER TABLE agent_traffic_settings ADD COLUMN IF NOT EXISTS udp_capture_bytes INTEGER",
        "ALTER TABLE agent_rewrite_rules ADD COLUMN IF NOT EXISTS secrets_encrypted TEXT",
        "ALTER TABLE agent_rewrite_rules ADD COLUMN IF NOT EXISTS hit_count INTEGER DEFAULT 0",
        "ALTER TABLE agent_rewrite_rules ADD COLUMN IF NOT EXISTS last_hit_at TIMESTAMP",
        "ALTER TABLE agent_rewrite_rules ADD COLUMN IF NOT EXISTS last_error TEXT",
        "ALTER TABLE agent_rewrite_rules ADD COLUMN IF NOT EXISTS last_error_at TIMESTAMP",
        "ALTER TABLE agent_ghidra_jobs ADD COLUMN IF NOT EXISTS file_name VARCHAR(255)",
        "ALTER TABLE agent_ghidra_jobs ADD COLUMN IF NOT EXISTS status VARCHAR(32)",
        "ALTER TABLE agent_ghidra_jobs ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP",
        "ALTER TABLE pentest_sessions ADD COLUMN IF NOT EXISTS engagement_replay JSONB DEFAULT '[]'",
        "ALTER TABLE pentest_sessions ADD COLUMN IF NOT EXISTS token_usage JSONB",
        "ALTER TABLE pentest_sessions ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION",

        # Vespasian / OpenAPI inventory — create_all will not add these to an
        # existing assets table, so any full Asset load 500s without them.
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS rest_endpoints JSON DEFAULT '[]'::json",
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS api_specs JSON DEFAULT '[]'::json",

        # T56 mobile application assets (docs/parity/n2-android-surface.md).
        "ALTER TYPE assettype ADD VALUE IF NOT EXISTS 'APP'",
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS bundle_id VARCHAR(255)",
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS app_name VARCHAR(255)",
        "ALTER TABLE assets ADD COLUMN IF NOT EXISTS platform VARCHAR(20)",
        "CREATE INDEX IF NOT EXISTS ix_assets_bundle_id ON assets (bundle_id)",
    ]

    try:
        with engine.connect() as conn:
            for stmt in ddl_statements:
                try:
                    conn.execute(text(stmt))
                except Exception as e:
                    logger.warning("oracle migration stmt skipped: %s", e)
            conn.commit()
        logger.info("Oracle schema migrations applied.")
    except Exception as exc:
        logger.error("Oracle schema migrations failed (non-fatal): %s", exc)


def apply_agent_ledger_migrations():
    """Add optional exact-call fingerprints to existing action receipt tables."""
    from sqlalchemy import text

    with engine.begin() as conn:
        conn.execute(text(
            "ALTER TABLE agent_action_receipts "
            "ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(64)"
        ))


def apply_rbac_migrations():
    """Add the optional custom-role link to existing users tables."""
    from sqlalchemy import text

    try:
        with engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS custom_role_id INTEGER "
                "REFERENCES org_roles(id) ON DELETE SET NULL"
            ))
    except Exception as exc:
        logger.error("RBAC schema migration failed (non-fatal): %s", exc)


def apply_scan_profile_migrations():
    """Upgrade legacy global profiles to tenant-aware profiles atomically."""
    from sqlalchemy import text

    statements = [
        "ALTER TABLE scan_profiles ADD COLUMN IF NOT EXISTS organization_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE",
        "ALTER TABLE scan_profiles ADD COLUMN IF NOT EXISTS created_by VARCHAR(100)",
        "ALTER TABLE scan_profiles DROP CONSTRAINT IF EXISTS scan_profiles_name_key",
        "DROP INDEX IF EXISTS ix_scan_profiles_name",
        "CREATE INDEX IF NOT EXISTS ix_scan_profiles_name_lookup ON scan_profiles(name)",
        "CREATE INDEX IF NOT EXISTS ix_scan_profiles_organization_id ON scan_profiles(organization_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_profiles_builtin_name ON scan_profiles (LOWER(name)) WHERE organization_id IS NULL",
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_profiles_org_name ON scan_profiles (organization_id, LOWER(name)) WHERE organization_id IS NOT NULL",
    ]
    try:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
        logger.info("Scan profile schema migrations applied.")
    except Exception as exc:
        logger.error("Scan profile schema migrations failed (non-fatal): %s", exc)


def ensure_default_admin():
    """Ensure a known-good admin account exists and is usable.

    Fails closed: without an explicit DEFAULT_ADMIN_PASSWORD we do NOT create or
    repair an admin account, so the platform never ships a predictable superuser.
    """
    default_email = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@judahsecurity.com")
    default_username = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
    default_password = os.getenv("DEFAULT_ADMIN_PASSWORD")

    _weak_passwords = {"admin123", "admin", "password", "changeme", "change-me"}
    if not default_password or default_password.strip().lower() in _weak_passwords:
        logger.warning(
            "Skipping default admin bootstrap: DEFAULT_ADMIN_PASSWORD is unset or weak. "
            "Set a strong DEFAULT_ADMIN_PASSWORD to auto-provision the admin account."
        )
        return

    db = SessionLocal()
    try:
        user = (
            db.query(User)
            .filter(or_(User.username == default_username, User.email == default_email))
            .first()
        )

        if not user:
            user = User(
                email=default_email,
                username=default_username,
                hashed_password=get_password_hash(default_password),
                full_name="System Administrator",
                role=UserRole.ADMIN,
                is_superuser=True,
                is_active=True,
            )
            db.add(user)
            db.commit()
            logger.info("Created default admin user with configured credentials.")
            return

        updated = False
        if not user.username:
            user.username = default_username
            updated = True
        if not user.email:
            user.email = default_email
            updated = True
        if not user.is_superuser:
            user.is_superuser = True
            updated = True
        if not user.is_active:
            user.is_active = True
            updated = True
        if user.role != UserRole.ADMIN:
            user.role = UserRole.ADMIN
            updated = True

        if updated:
            db.add(user)
            db.commit()
            logger.info("Default admin user validated/updated.")
        else:
            logger.info("Default admin user already valid.")
    except Exception as exc:
        logger.error(f"Failed to ensure default admin user: {exc}")
    finally:
        db.close()


def ensure_default_scan_profiles():
    """Idempotently install the built-in profiles used by the scan launcher."""
    db = SessionLocal()
    try:
        existing_names = {
            name for (name,) in db.query(ScanProfile.name)
            .filter(ScanProfile.organization_id.is_(None))
            .all()
        }
        for definition in DEFAULT_PROFILES:
            if definition["name"] not in existing_names:
                db.add(ScanProfile(**definition, organization_id=None))
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.error("Failed to ensure default scan profiles: %s", exc)
    finally:
        db.close()
