# Models module
from app.models.user import User, UserRole
from app.models.org_role import OrgRole
from app.models.organization import Organization
from app.models.netblock import Netblock  # Must be imported BEFORE Asset due to FK reference
from app.models.business_application import BusinessApplication  # before Asset/Vulnerability (FK)
from app.models.asset import Asset, AssetType, AssetStatus
from app.models.emerging_check_run import EmergingCheckRun
from app.models.sitemap_entry import SitemapEntry, SitemapEvidence
from app.models.app_graph import AppGraphEdge, AppGraphNode
from app.models.finding_exception import FindingException, ExceptionType, ExceptionStatus
from app.models.vulnerability import Vulnerability, Severity, VulnerabilityStatus
from app.models.finding_validation import (
    FindingValidation,
    ValidationStatus,
    ValidationVerdict,
)
from app.models.scan import Scan, ScanType, ScanStatus
from app.models.technology import Technology, asset_technologies, WAPPALYZER_CATEGORIES
from app.models.scan_profile import ScanProfile, ProfileType, DEFAULT_PROFILES
from app.models.port_service import PortService, Protocol, PortState, RISKY_PORTS, SERVICE_NAMES
from app.models.screenshot import Screenshot, ScreenshotStatus, ScreenshotSchedule
from app.models.api_config import APIConfig, ExternalService, DEFAULT_RATE_LIMITS
from app.models.label import Label, asset_labels
from app.models.scan_schedule import ScanSchedule, ScheduleFrequency, CONTINUOUS_SCAN_TYPES
from app.models.scan_config import (
    ScanConfig,
    DEFAULT_PORT_LISTS,
    DEFAULT_NMAP_PROFILES,
    seed_default_port_lists,
    seed_default_nmap_profiles,
)
from app.models.acquisition import Acquisition, AcquisitionStatus, AcquisitionType
from app.models.agent_note import AgentNote
from app.models.agent_knowledge import AgentKnowledge
from app.models.agent_palace import AgentPalaceDrawer
from app.models.agent_conversation import AgentConversation
from app.models.scoped_assessment_run import ScopedAssessmentRun
from app.models.prowl_publication import ProwlPublication
from app.models.recon_job import ReconJob, ReconWorkerHeartbeat
from app.models.project_settings import (
    ProjectSettings,
    ALL_MODULES,
    get_default_config,
    MODULE_AGENT,
    MODULE_WAPPALYZER,
    MODULE_NUCLEI,
    MODULE_SCAN_TOGGLES,
)
from app.models.pentest_session import (
    PentestSession,
    ExploitResult,
    PentestPhase,
    ExploitCategory,
    ExploitStatus,
)
from app.models.workflow import (
    Workflow,
    WorkflowVersion,
    WorkflowScript,
    WorkflowRun,
    WorkflowNodeRun,
    WorkflowArtifact,
    WorkflowKind,
    WorkflowRunStatus,
    WorkflowNodeRunStatus,
    ScriptLanguage,
)
from app.models.wiz_integration import WizIntegration, WizApplicationEndpoint
from app.models.tenable_integration import TenableVmIntegration
from app.models.crowdstrike_integration import CrowdStrikeIntegration, CrowdStrikeAssetLink
from app.models.exposure_evidence import FindingSourceEvidence, ExposurePath, ExposurePathStep
from app.models.netbrain_integration import NetBrainIntegration
from app.models.agent_api_key import AgentAPIKey
from app.models.runtime_host import RuntimeHost
from app.models.code_repository import CodeRepository

__all__ = [
    "User",
    "UserRole",
    "Organization",
    "Netblock",
    "Asset",
    "EmergingCheckRun",
    "AssetType",
    "AssetStatus",
    "SitemapEntry",
    "SitemapEvidence",
    "AppGraphEdge",
    "AppGraphNode",
    "FindingException",
    "ExceptionType",
    "ExceptionStatus",
    "Vulnerability",
    "Severity",
    "VulnerabilityStatus",
    "FindingValidation",
    "ValidationStatus",
    "ValidationVerdict",
    "Scan",
    "ScanType",
    "ScanStatus",
    "Technology",
    "asset_technologies",
    "WAPPALYZER_CATEGORIES",
    "ScanProfile",
    "ProfileType",
    "DEFAULT_PROFILES",
    "PortService",
    "Protocol",
    "PortState",
    "RISKY_PORTS",
    "SERVICE_NAMES",
    "Screenshot",
    "ScreenshotStatus",
    "ScreenshotSchedule",
    "APIConfig",
    "ExternalService",
    "DEFAULT_RATE_LIMITS",
    "Label",
    "asset_labels",
    "ScanSchedule",
    "ScheduleFrequency",
    "CONTINUOUS_SCAN_TYPES",
    "ScanConfig",
    "DEFAULT_PORT_LISTS",
    "DEFAULT_NMAP_PROFILES",
    "seed_default_port_lists",
    "seed_default_nmap_profiles",
    "Acquisition",
    "AcquisitionStatus",
    "AcquisitionType",
    "AgentNote",
    "AgentKnowledge",
    "AgentPalaceDrawer",
    "AgentConversation",
    "ReconJob",
    "ReconWorkerHeartbeat",
    "ProjectSettings",
    "ALL_MODULES",
    "get_default_config",
    "MODULE_AGENT",
    "MODULE_WAPPALYZER",
    "MODULE_NUCLEI",
    "MODULE_SCAN_TOGGLES",
    "PentestSession",
    "ExploitResult",
    "PentestPhase",
    "ExploitCategory",
    "ExploitStatus",
    "Workflow",
    "WorkflowVersion",
    "WorkflowScript",
    "WorkflowRun",
    "WorkflowNodeRun",
    "WorkflowArtifact",
    "WorkflowKind",
    "WorkflowRunStatus",
    "WorkflowNodeRunStatus",
    "WizIntegration",
    "WizApplicationEndpoint",
    "TenableVmIntegration",
    "CrowdStrikeIntegration",
    "CrowdStrikeAssetLink",
    "FindingSourceEvidence",
    "ExposurePath",
    "ExposurePathStep",
    "NetBrainIntegration",
    "AgentAPIKey",
    "RuntimeHost",
    "CodeRepository",
    "ScriptLanguage",
]

# Mark findings for severity re-evaluation whenever a scoring input changes,
# in every process that writes through the ORM.
from app.services.severity_dirty import register as _register_severity_dirty  # noqa: E402

_register_severity_dirty()
