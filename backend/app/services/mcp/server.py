"""
MCP Server Implementation

Provides a server for exposing security tools via the Model Context Protocol.
"""

import asyncio
import json
import logging
import os
import re
import signal
import shlex
import subprocess
import time
from typing import Optional, List, Dict, Any, Callable, Union
from datetime import datetime
from dataclasses import dataclass, field, asdict
from enum import Enum

from app.core.config import settings
from aegis_praetorium import (
    HookContext as LictorHookContext,
    PostHookContext as LictorPostHookContext,
    get_augur,
    get_censor,
    get_lictor,
)

logger = logging.getLogger(__name__)


def _current_tenant_context() -> tuple:
    """Pull (user_id, org_id, session_id) from agent ContextVars without circular imports."""
    try:
        from app.services.agent.tools import (
            current_user_id,
            current_organization_id,
            current_session_id,
        )
        return (
            current_user_id.get(),
            current_organization_id.get(),
            current_session_id.get(),
        )
    except Exception:
        return (None, None, None)

async def _tenant_fetch_policy():
    """r1: the calling organization's fetch policy for a platform service
    (JS URL secrets, retire.js) run by an MCP wrapper, or None when there is
    no calling organization or its scope cannot be read (the wrapper refuses:
    there is no unscoped fallback). Hosts a person approved for the current
    agent call skip the organization check, as in the Lictor scope hook."""
    from app.services import target_scope

    _user, org_id, _session = _current_tenant_context()
    if org_id in (None, ""):
        return None
    scope = await asyncio.to_thread(target_scope.load_org_scope, org_id)
    if scope is None:
        return None
    from app.services.agent.tool_target_scope import _call_approved

    return target_scope.org_fetch_policy(scope, _call_approved.get())


def _scope_refusal() -> Dict[str, Any]:
    return {"success": False, "output": "",
            "error": ("scope_unavailable: no calling organization, or its scope could not be "
                      "read; nothing was fetched"),
            "exit_code": -1}


async def _tenant_scan_scope() -> Optional[Dict[str, Any]]:
    """``{"scope": ..., "extra_hosts": ...}`` for an in-process probe under the
    current organization (m3), ``{}`` without one or with enforcement off,
    None when the scope cannot be read (the caller refuses)."""
    from app.services import target_scope

    _user, org_id, _session = _current_tenant_context()
    if org_id in (None, "") or not target_scope.agent_enforced():
        return {}
    await target_scope.ensure_loaded(org_id)
    scope, loaded = target_scope.cached_scope(org_id)
    if not loaded or scope is None:
        return None
    from app.services.agent.tool_target_scope import _call_approved

    return {"scope": scope, "extra_hosts": _call_approved.get()}


async def _cli_egress_job(tool_name: str, org_id):
    """The CLI egress job of one agent tool call (r2): the organization's
    scope, the run's scope (when the agent gate saw the call) and the hosts
    approved for it. A no-op without an organization or with enforcement off;
    when the scope cannot be read, every network CLI of the call is refused."""
    import contextlib

    from app.services import cli_egress, target_scope

    if org_id in (None, "") or not target_scope.agent_enforced() or not cli_egress.enabled():
        return contextlib.nullcontext()
    await target_scope.ensure_loaded(org_id)
    scope, loaded = target_scope.cached_scope(org_id)
    from app.services.agent.tool_target_scope import _call_approved, call_run_scope

    run = call_run_scope()  # as the agent gate does, on the loop
    extra = set(_call_approved.get())
    run_hosts = None
    if run is not None:
        run_hosts, grants = run
        extra |= set(grants)
    return cli_egress.scope_job(scope if loaded else None, extra_hosts=extra, run_hosts=run_hosts,
                                label=f"agent {tool_name}")


# Help commands should return quickly; use short timeout so missing binaries fail fast
MCP_HELP_TIMEOUT = 15


class ToolType(str, Enum):
    """Types of MCP tools."""
    SCAN = "scan"
    QUERY = "query"
    ANALYZE = "analyze"
    EXPLOIT = "exploit"
    UTILITY = "utility"


@dataclass
class MCPTool:
    """Definition of an MCP tool."""
    name: str
    description: str
    tool_type: ToolType
    parameters: Dict[str, Any]
    required_params: List[str] = field(default_factory=list)
    phase: str = "informational"
    handler: Optional[Callable] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "name": self.name,
            "description": self.description,
            "type": self.tool_type.value,
            "parameters": self.parameters,
            "required": self.required_params,
            "phase": self.phase,
        }


class MCPToolRegistry:
    """Registry for MCP tools."""
    
    def __init__(self):
        self.tools: Dict[str, MCPTool] = {}
    
    def register(self, tool: MCPTool):
        """Register a tool."""
        self.tools[tool.name] = tool
        logger.info(f"Registered MCP tool: {tool.name}")
    
    def get(self, name: str) -> Optional[MCPTool]:
        """Get a tool by name."""
        return self.tools.get(name)
    
    def list_tools(self) -> List[Dict[str, Any]]:
        """List all registered tools."""
        return [tool.to_dict() for tool in self.tools.values()]
    
    def get_tools_for_phase(self, phase: str) -> List[Dict[str, Any]]:
        """Get tools available in a specific phase."""
        return [
            tool.to_dict() for tool in self.tools.values()
            if tool.phase == phase or tool.phase == "all"
        ]


class MCPServer:
    """
    MCP Server for exposing security tools.
    
    Supports both SSE (Server-Sent Events) and stdio transports.
    """
    
    def __init__(self, name: str = "asm-mcp-server"):
        self.name = name
        self.registry = MCPToolRegistry()
        self._register_default_tools()
    
    def _register_default_tools(self):
        """Register default security tools."""
        
        # Nuclei vulnerability scanner
        self.registry.register(MCPTool(
            name="execute_nuclei",
            description="Run Nuclei vulnerability scanner against targets. Supports templates, severity filtering, and various output formats.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Nuclei CLI arguments (e.g., '-u http://target.com -severity critical,high -jsonl')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_nuclei,
        ))
        
        # Nuclei help
        self.registry.register(MCPTool(
            name="nuclei_help",
            description="Get Nuclei command usage information.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._nuclei_help,
        ))
        
        # Naabu port scanner
        self.registry.register(MCPTool(
            name="execute_naabu",
            description="Run Naabu port scanner. Fast SYN/CONNECT port scanning.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Naabu CLI arguments (e.g., '-host 192.168.1.1 -p 1-1000 -json')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_naabu,
        ))
        
        # Naabu help
        self.registry.register(MCPTool(
            name="naabu_help",
            description="Get Naabu command usage information.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._naabu_help,
        ))
        
        # HTTPX HTTP prober
        self.registry.register(MCPTool(
            name="execute_httpx",
            description="Run HTTPX to probe HTTP endpoints for live URLs and technology detection.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "HTTPX CLI arguments (e.g., '-u http://target.com -json -tech-detect')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_httpx,
        ))
        
        # Subfinder subdomain discovery
        self.registry.register(MCPTool(
            name="execute_subfinder",
            description="Run Subfinder for subdomain enumeration.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Subfinder CLI arguments (e.g., '-d example.com -json')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_subfinder,
        ))

        # Subfaster — fast passive enum (includes crt.name by default)
        self.registry.register(MCPTool(
            name="execute_subfaster",
            description=(
                "Run Subfaster for fast passive subdomain enumeration. "
                "Speed-focused subfinder fork; default keyless sources include "
                "crt (crt.name), shodanct, rapiddns, thc, submd, hackertarget, sitedossier. "
                "Example: execute_subfaster(args='-d example.com')"
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Subfaster CLI arguments (e.g., '-d example.com' or '-d example.com -all -oJ')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_subfaster,
        ))
        self.registry.register(MCPTool(
            name="subfaster_help",
            description="Get Subfaster command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._subfaster_help,
        ))
        
        # DNSX DNS toolkit
        self.registry.register(MCPTool(
            name="execute_dnsx",
            description="Run DNSX for DNS resolution and record enumeration.",
            tool_type=ToolType.QUERY,
            parameters={
                "args": {
                    "type": "string",
                    "description": "DNSX CLI arguments (e.g., '-d example.com -a -aaaa -mx -ns')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_dnsx,
        ))
        
        # Katana web crawler
        self.registry.register(MCPTool(
            name="execute_katana",
            description=(
                "Run ProjectDiscovery Katana (CLI HTTP crawler) for bulk URL/JS discovery. "
                "Use to enrich after execute_interceptor / execute_deep_crawl — not as a "
                "replacement for Site Spider on CDN/WAF/SPA apps (those often block CLI crawlers). "
                "Chrome-tab spider = 'katana inside real Chrome'; this tool is the standalone CLI."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Katana CLI arguments (e.g., '-u https://target.com -d 5 -jc -jsonl -silent')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_katana,
        ))
        
        # Curl HTTP client
        self.registry.register(MCPTool(
            name="execute_curl",
            description=(
                "Read-only GET/HEAD HTTP request. One in-scope URL; encoded SQLi/XSS "
                "query bytes are allowed as data. For POST bodies or browser execution "
                "proof, use scoped request replay or browser tools."
            ),
            tool_type=ToolType.QUERY,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Curl CLI arguments (e.g., '-s -i http://target.com/')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_curl,
        ))
        
        # Help tools: agent can query usage for each tool
        self.registry.register(MCPTool(
            name="httpx_help",
            description="Get HTTPX command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._httpx_help,
        ))
        self.registry.register(MCPTool(
            name="subfinder_help",
            description="Get Subfinder command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._subfinder_help,
        ))
        self.registry.register(MCPTool(
            name="dnsx_help",
            description="Get DNSX command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._dnsx_help,
        ))
        self.registry.register(MCPTool(
            name="katana_help",
            description="Get Katana crawler command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._katana_help,
        ))
        
        # Atlas (Aegis Vanguard) - org-wide attack surface mapping (wraps Praetorian pius)
        self.registry.register(MCPTool(
            name="execute_atlas",
            description="Atlas — Aegis Vanguard's attack-surface cartographer (wraps Praetorian pius). Example: 'run --org \"Acme Corp\" --domain acme.com --output ndjson --mode passive'. Discovers domains (CT logs, passive DNS, WHOIS, GLEIF) and IP netblocks across all 5 RIRs.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Atlas/pius CLI arguments (e.g., 'run --org \"Acme Corp\" --domain acme.com --output ndjson --mode passive')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_atlas,
        ))
        self.registry.register(MCPTool(
            name="atlas_help",
            description="Get Atlas (pius) command usage and plugin list.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._atlas_help,
        ))

        # Argus (Aegis Vanguard) - all-seeing secrets scanner (wraps Praetorian titus)
        self.registry.register(MCPTool(
            name="execute_argus",
            description="Argus — Aegis Vanguard's all-seeing secrets scanner (wraps Praetorian titus, 487 detection rules, optional live credential validation). Example: 'scan /path/to/repo --format json --validate' or 'scan github.com/org/repo --format json'.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Argus/titus CLI arguments (e.g., 'scan /workspace/target --format json --validate')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_argus,
        ))
        self.registry.register(MCPTool(
            name="argus_help",
            description="Get Argus (titus) command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._argus_help,
        ))

        # Hermes (Aegis Vanguard) - remote secrets finder (wraps TruffleHog v3)
        self.registry.register(MCPTool(
            name="execute_hermes",
            description=(
                "Hermes — Aegis Vanguard's remote secrets-finder (wraps TruffleHog v3). "
                "Hunts leaked credentials in sources outside the local filesystem: "
                "GitHub/GitLab orgs, S3/GCS/Azure blobs, Docker images, Postman workspaces, "
                "Jenkins, Jira, Confluence, and more. Complements Argus (local secrets). "
                "Examples: 'git https://github.com/org/repo --json --no-update', "
                "'github --org=acme --only-verified --json --no-update', "
                "'s3 --bucket=my-bucket --json --no-update', "
                "'docker --image=acme/app:latest --json --no-update'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Hermes/trufflehog CLI arguments (e.g., 'github --org=acme --only-verified --json --no-update')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_hermes,
        ))
        self.registry.register(MCPTool(
            name="hermes_help",
            description="Get Hermes (trufflehog) command usage and available sources.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._hermes_help,
        ))

        # Janus (Aegis Vanguard) - DAST gatekeeper (wraps OWASP ZAP)
        self.registry.register(MCPTool(
            name="execute_janus",
            description=(
                "Janus — Aegis Vanguard's two-faced DAST gatekeeper (wraps OWASP ZAP). "
                "Baseline mode = passive spider + passive rules only (CI-safe). "
                "Full mode = baseline + active attack scan (in-scope only). "
                "Complements nuclei by actually spidering the app, maintaining session, "
                "and finding reflective XSS / CSRF / CORS / business-logic issues. "
                "Examples: 'zap-baseline.py -t https://example.com -J report.json -m 5', "
                "'zap-full-scan.py -t https://example.com -J report.json -m 10 -j'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Janus/ZAP CLI arguments (e.g., 'zap-baseline.py -t https://example.com -J report.json -m 5')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_janus,
        ))
        self.registry.register(MCPTool(
            name="janus_help",
            description="Get Janus (OWASP ZAP baseline/full) command usage.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._janus_help,
        ))

        # Themis (Aegis Vanguard) - cloud CSPM (wraps Prowler)
        self.registry.register(MCPTool(
            name="execute_themis",
            description=(
                "Themis — Aegis Vanguard's cloud compliance & posture oracle (wraps Prowler). "
                "Audits AWS, Azure, GCP, and Kubernetes against CIS, NIST, PCI-DSS, "
                "ISO 27001, HIPAA, SOC 2, MITRE ATT&CK, FedRAMP, GDPR — read-only, "
                "uses the machine's existing cloud credentials. "
                "Examples: 'aws --output-formats json-ocsf --compliance cis_1.5_aws', "
                "'kubernetes --output-formats json-ocsf --services apiserver', "
                "'gcp --output-formats json-ocsf --services iam,storage'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Prowler CLI arguments, starting with provider (aws|azure|gcp|kubernetes)."
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_themis,
        ))
        self.registry.register(MCPTool(
            name="themis_help",
            description="Get Themis (Prowler) command usage and provider list.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._themis_help,
        ))

        # TLDFinder (ProjectDiscovery) - TLD/domain discovery
        self.registry.register(MCPTool(
            name="execute_tldfinder",
            description="Run tldfinder to discover subdomains/domains from multiple sources. Use for better TLD coverage (e.g. -d example.com -dm domain -oJ).",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "tldfinder CLI arguments (e.g., '-d example.com -dm domain -oJ')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_tldfinder,
        ))
        self.registry.register(MCPTool(
            name="tldfinder_help",
            description="Get tldfinder command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._tldfinder_help,
        ))
        
        # WaybackURLs - historical URL discovery
        self.registry.register(MCPTool(
            name="execute_waybackurls",
            description="Run waybackurls to fetch historical URLs for a domain from the Wayback Machine.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "waybackurls CLI arguments (e.g., 'example.com' or pipe from stdin)"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_waybackurls,
        ))
        self.registry.register(MCPTool(
            name="waybackurls_help",
            description="Get waybackurls command usage (if available).",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._waybackurls_help,
        ))
        
        # Nmap - network exploration and service detection (Guardian-style)
        self.registry.register(MCPTool(
            name="execute_nmap",
            description="Run Nmap for port scanning, service/version detection, or script scanning. Example: '-sV -sC -p 80,443 target.com' or '-Pn -sT 192.168.1.0/24'.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Nmap CLI arguments (e.g., '-sV -sC -p 80,443,8080 example.com')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_nmap,
        ))
        self.registry.register(MCPTool(
            name="nmap_help",
            description="Get Nmap command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._nmap_help,
        ))
        
        # Masscan - ultra-fast port scanner (Guardian-style)
        self.registry.register(MCPTool(
            name="execute_masscan",
            description="Run Masscan for very fast port scanning (often requires root). Example: '192.168.1.0/24 -p80,443 --rate=1000'.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Masscan CLI arguments (e.g., '10.0.0.0/8 -p80,443,8080 --rate=1000')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_masscan,
        ))
        self.registry.register(MCPTool(
            name="masscan_help",
            description="Get Masscan command usage.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._masscan_help,
        ))
        
        # FFuf - web fuzzer for directory/parameter discovery (Guardian-style)
        self.registry.register(MCPTool(
            name="execute_ffuf",
            description="Run FFuf for web fuzzing (directory brute-forcing, vhost discovery, parameter fuzzing). Example: '-u https://target.com/FUZZ -w wordlist.txt -mc 200'.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "FFuf CLI arguments (e.g., '-u https://example.com/FUZZ -w /path/to/wordlist -mc 200,301')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_ffuf,
        ))
        self.registry.register(MCPTool(
            name="ffuf_help",
            description="Get FFuf command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._ffuf_help,
        ))
        
        # Amass - subdomain/network mapping (Guardian-style)
        self.registry.register(MCPTool(
            name="execute_amass",
            description="Run Amass for subdomain enumeration and network mapping (passive/active). Example: 'enum -d example.com -json -' or 'intel -org Example'.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Amass CLI arguments (e.g., 'enum -d example.com -o out.txt')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_amass,
        ))
        self.registry.register(MCPTool(
            name="amass_help",
            description="Get Amass command usage.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._amass_help,
        ))
        
        # WhatWeb - tech fingerprinting (Guardian-style; requires: gem install whatweb or apt install whatweb)
        self.registry.register(MCPTool(
            name="execute_whatweb",
            description="Run WhatWeb to identify web technologies (CMS, frameworks, servers, versions). Example: 'https://example.com' or '-a 1 --no-errors https://target.com'. Requires WhatWeb CLI installed.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "WhatWeb CLI arguments (URL and optional flags like -a 1, --log-json)"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_whatweb,
        ))
        self.registry.register(MCPTool(
            name="whatweb_help",
            description="Get WhatWeb command usage.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._whatweb_help,
        ))
        
        # Knockpy - active subdomain brute-forcing
        self.registry.register(MCPTool(
            name="execute_knockpy",
            description="Run Knockpy for active subdomain brute-forcing and DNS enumeration. Discovers subdomains by wordlist-based brute-forcing and zone transfer checks.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Knockpy CLI arguments (e.g., 'example.com' or 'example.com --json')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_knockpy,
        ))
        self.registry.register(MCPTool(
            name="knockpy_help",
            description="Get Knockpy command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._knockpy_help,
        ))
        
        # GAU (GetAllUrls) - passive URL discovery from multiple sources
        self.registry.register(MCPTool(
            name="execute_gau",
            description="Run GAU (GetAllUrls) for passive URL discovery from Wayback Machine, Common Crawl, OTX, and URLScan. More comprehensive than waybackurls as it aggregates multiple archive sources.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "GAU CLI arguments (e.g., 'example.com' or 'example.com --subs --json')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_gau,
        ))
        self.registry.register(MCPTool(
            name="gau_help",
            description="Get GAU (GetAllUrls) command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._gau_help,
        ))
        
        # Kiterunner - API endpoint brute-forcer
        self.registry.register(MCPTool(
            name="execute_kiterunner",
            description="Run Kiterunner for API endpoint brute-forcing. Discovers hidden API routes using smart wordlists and content-length analysis. Effective for finding undocumented REST/GraphQL endpoints.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Kiterunner CLI arguments (e.g., 'scan https://target.com -w routes-large.kite' or 'scan https://target.com -A=apiroutes-210228')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_kiterunner,
        ))
        self.registry.register(MCPTool(
            name="kiterunner_help",
            description="Get Kiterunner command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._kiterunner_help,
        ))
        
        # Wappalyzer - technology fingerprinting (Python-based, uses built-in fingerprint DB)
        self.registry.register(MCPTool(
            name="execute_wappalyzer",
            description="Run Wappalyzer technology fingerprinting against a URL. Detects 6,000+ technologies including CMS, frameworks, analytics, CDN, WAF, payment processors, and more. Returns JSON with detected technologies, versions, and confidence scores.",
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Target URL to fingerprint (e.g., 'https://example.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_wappalyzer,
        ))
        
        # crt.sh - certificate transparency subdomain discovery
        self.registry.register(MCPTool(
            name="execute_crtsh",
            description="Query crt.sh certificate transparency logs to discover subdomains from SSL/TLS certificates. Passive reconnaissance - no direct target interaction. Returns subdomains found in CT logs.",
            tool_type=ToolType.QUERY,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Domain to query CT logs for (e.g., 'example.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_crtsh,
        ))

        # crt.name - aggregated CT/DNS subdomain index
        self.registry.register(MCPTool(
            name="execute_crt_name",
            description=(
                "Query crt.name aggregated subdomain index for an apex domain. "
                "Combines live CT logs, historical CT backfill, Common Crawl, ICANN CZDS, "
                "ProjectDiscovery Chaos, DNS blocklists, and active probing. Free, no API key. "
                "Returns subdomains with first-seen dates when available. "
                "Use alongside execute_crtsh for broader passive coverage."
            ),
            tool_type=ToolType.QUERY,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Apex domain to query (eTLD+1, e.g., 'example.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_crt_name,
        ))
        
        # Schemathesis - API fuzzer for OpenAPI/GraphQL schemas
        self.registry.register(MCPTool(
            name="execute_schemathesis",
            description=(
                "Run Schemathesis API fuzzer against OpenAPI or GraphQL schema endpoints. "
                "Automatically generates test cases from the schema to find server errors, "
                "validation issues, and security flaws (500 errors, crashes, auth bypasses). "
                "Provide the URL to the OpenAPI spec (e.g., /openapi.json, /swagger.json, /docs) "
                "or a GraphQL endpoint."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Schemathesis CLI arguments (e.g., 'run https://target.com/openapi.json --checks all' or 'run https://target.com/graphql --checks all')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_schemathesis,
        ))
        self.registry.register(MCPTool(
            name="schemathesis_help",
            description="Get Schemathesis command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._schemathesis_help,
        ))

        # OWASP ASTF — API Top 10 complementary scanner for detected APIs
        self.registry.register(MCPTool(
            name="execute_astf",
            description=(
                "OWASP API Security Testing Framework (ASTF) — complementary scanner for "
                "APIs already discovered in crawl/recon. Covers OWASP API Security Top 10 "
                "2023 structural checks (BOLA/BFLA, mass assignment signals, JWT attacks, "
                "missing auth, rate-limit heuristics) plus GraphQL / gRPC / mTLS depth. "
                "Use AFTER execute_interceptor/deep_crawl (or OpenAPI discovery) when the "
                "capability map shows REST/OpenAPI/GraphQL — not as a substitute for "
                "compare_requests dual-identity proofs. Pass API base URL; include --token "
                "when you have a bearer. Treat CRITICAL/HIGH hits as hypotheses to prove."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Bare API base URL, CLI flags, or JSON: "
                        '{"url":"https://api.target.com","token":"<jwt>"} or '
                        '"-u https://api.target.com --token <jwt> -f JSON"'
                    ),
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_astf,
        ))
        self.registry.register(MCPTool(
            name="astf_help",
            description="Show ASTF availability and common flags for execute_astf.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._astf_help,
        ))
        
        # SQLMap - SQL injection automation
        self.registry.register(MCPTool(
            name="execute_sqlmap",
            description=(
                "Run SQLMap as a bounded confirmation step for a specific observed request "
                "and parameter after a response-driven SQLi lead. Use detection-only flags "
                "and preserve the captured request shape; database enumeration is not proof."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": "SQLMap detection arguments for the exact observed URL/request and parameter."
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_sqlmap,
        ))
        self.registry.register(MCPTool(
            name="sqlmap_help",
            description="Get SQLMap command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._sqlmap_help,
        ))
        
        # Nikto - web server vulnerability scanner
        self.registry.register(MCPTool(
            name="execute_nikto",
            description=(
                "Run Nikto web server vulnerability scanner. Checks for dangerous files, "
                "outdated server versions, insecure configurations, default files, and "
                "6,700+ potentially dangerous CGIs. "
                "Example: '-h http://target.com -Format json'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Nikto CLI arguments (e.g., '-h http://target.com -Format json')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_nikto,
        ))
        self.registry.register(MCPTool(
            name="nikto_help",
            description="Get Nikto command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._nikto_help,
        ))
        
        # wafw00f - WAF detection
        self.registry.register(MCPTool(
            name="execute_wafw00f",
            description=(
                "Run wafw00f to detect Web Application Firewalls (WAFs). "
                "Identifies WAF vendor/product protecting a website. "
                "Useful to run before injection testing to understand protections. "
                "Example: 'https://target.com' or '-a https://target.com' (test all WAFs)."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "wafw00f CLI arguments (e.g., 'https://target.com' or '-a https://target.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_wafw00f,
        ))
        self.registry.register(MCPTool(
            name="wafw00f_help",
            description="Get wafw00f command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._wafw00f_help,
        ))
        
        # testssl.sh - TLS/SSL testing
        self.registry.register(MCPTool(
            name="execute_testssl",
            description=(
                "Run testssl.sh for comprehensive TLS/SSL testing. Checks protocols, ciphers, "
                "vulnerabilities (Heartbleed, POODLE, BEAST, ROBOT, etc.), certificate details, "
                "and security headers. Example: 'https://target.com' or '--json https://target.com'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "testssl.sh CLI arguments (e.g., 'https://target.com' or '--json https://target.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_testssl,
        ))
        self.registry.register(MCPTool(
            name="testssl_help",
            description="Get testssl.sh command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._testssl_help,
        ))
        
        # SSLyze - Python TLS scanner
        self.registry.register(MCPTool(
            name="execute_sslyze",
            description=(
                "Run SSLyze for fast TLS/SSL configuration analysis. Tests certificate validation, "
                "supported cipher suites, protocol versions, and known TLS vulnerabilities. "
                "Python-based, faster than testssl.sh for targeted checks. "
                "Example: 'target.com' or '--json_out=- target.com:443'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "SSLyze CLI arguments (e.g., 'target.com' or '--json_out=- target.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_sslyze,
        ))
        self.registry.register(MCPTool(
            name="sslyze_help",
            description="Get SSLyze command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._sslyze_help,
        ))
        
        # Arjun - HTTP parameter discovery
        self.registry.register(MCPTool(
            name="execute_arjun",
            description=(
                "Run Arjun for HTTP parameter discovery. Finds hidden GET/POST parameters "
                "using a smart wordlist and response analysis. Useful before injection testing. "
                "Example: '-u https://target.com/api/endpoint' or '-u https://target.com/search -m POST'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Arjun CLI arguments (e.g., '-u https://target.com/search')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_arjun,
        ))
        self.registry.register(MCPTool(
            name="arjun_help",
            description="Get Arjun command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._arjun_help,
        ))
        
        # WPScan - WordPress scanner
        self.registry.register(MCPTool(
            name="execute_wpscan",
            description=(
                "Run WPScan for WordPress vulnerability scanning. Detects WordPress version, "
                "plugins, themes, users, and known vulnerabilities. Use when WordPress is detected. "
                "Example: '--url https://target.com --enumerate vp,vt,u' or '--url https://target.com --api-token YOUR_TOKEN'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "WPScan CLI arguments (e.g., '--url https://target.com --enumerate vp,vt,u')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_wpscan,
        ))
        self.registry.register(MCPTool(
            name="wpscan_help",
            description="Get WPScan command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._wpscan_help,
        ))
        
        # XSStrike - XSS scanner
        self.registry.register(MCPTool(
            name="execute_xsstrike",
            description=(
                "Run bounded XSStrike on one observed GET URL after a reflection or "
                "DOM-sink lead. No crawl, POST, or proxy override. Its output is a "
                "lead until fresh browser execution confirms the exact context."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": "XSStrike CLI arguments (e.g., '-u \"https://target.com/search?q=test\"')"
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_xsstrike,
        ))
        self.registry.register(MCPTool(
            name="xsstrike_help",
            description="Get XSStrike command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._xsstrike_help,
        ))

        # Dalfox - XSS scanner / verifier (hahwul/dalfox)
        self.registry.register(MCPTool(
            name="execute_dalfox",
            description=(
                "Run Dalfox for fast XSS scanning and verification (reflected/stored/DOM). "
                "Stronger confirmation than XSStrike for many targets. "
                "Example: 'url \"https://target.com/search?q=test\" --skip-bav' "
                "or 'url \"https://target.com/search?q=test\" --mining-dict'."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Dalfox CLI arguments (e.g. 'url \"https://target.com/search?q=test\"')",
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_dalfox,
        ))
        self.registry.register(MCPTool(
            name="dalfox_help",
            description="Get Dalfox command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._dalfox_help,
        ))

        # Commix - command injection
        self.registry.register(MCPTool(
            name="execute_commix",
            description=(
                "Run Commix to detect and confirm OS command injection on HTTP parameters. "
                "Use only on high-signal params from the capability map. "
                "Example: '--url=\"https://target.com/ping?host=127.0.0.1\" --batch'."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Commix CLI arguments (always include --batch)",
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_commix,
        ))
        self.registry.register(MCPTool(
            name="commix_help",
            description="Get Commix command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._commix_help,
        ))

        # Hydra - credential brute (bounded)
        self.registry.register(MCPTool(
            name="execute_hydra",
            description=(
                "Run THC-Hydra for protocol/login credential testing. "
                "Prefer tiny username/password lists and always use -f (exit on first success). "
                "Example: '-L users.txt -P pass.txt target.com http-post-form "
                "\"/login:user=^USER^&pass=^PASS^:F=Invalid\" -f -t 4'. "
                "For light web sprays prefer test_credential_spray."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Hydra CLI arguments (include -f; keep -t small)",
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_hydra,
        ))
        self.registry.register(MCPTool(
            name="hydra_help",
            description="Get Hydra command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._hydra_help,
        ))

        # Feroxbuster - recursive content discovery
        self.registry.register(MCPTool(
            name="execute_feroxbuster",
            description=(
                "Run Feroxbuster for bounded directory / path discovery after the browser "
                "crawl. Prefer /opt/wordlists/app-dirs-common.txt with -d 1 and rate limits "
                "to find login/reset/admin/.git/swagger/backups for misconfig context — "
                "not a full DirBuster SecLists spray. Example: "
                "'-u https://target.com -w /opt/wordlists/app-dirs-common.txt -d 1 -t 20 "
                "--rate-limit 50 -q'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Feroxbuster CLI arguments",
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_feroxbuster,
        ))
        self.registry.register(MCPTool(
            name="feroxbuster_help",
            description="Get Feroxbuster command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._feroxbuster_help,
        ))

        # Gitleaks - secret scanning
        self.registry.register(MCPTool(
            name="execute_gitleaks",
            description=(
                "Run Gitleaks to detect hardcoded secrets (API keys, passwords, tokens) in git repos "
                "or directories. Scans commit history for leaked credentials. "
                "Example: 'detect --source /path/to/repo' or 'detect --source https://github.com/org/repo'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "Gitleaks CLI arguments (e.g., 'detect --source /path/to/repo --report-format json')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_gitleaks,
        ))
        self.registry.register(MCPTool(
            name="gitleaks_help",
            description="Get Gitleaks command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._gitleaks_help,
        ))

        # Remote JS / text assets — secret scan (fetch + gitleaks --no-git + regex hints)
        self.registry.register(MCPTool(
            name="scan_js_urls_for_secrets",
            description=(
                "Download one or more http(s) URLs (typically .js bundles from Katana/crawl), "
                "write them to a temp directory, run Gitleaks in --no-git mode for hardcoded secrets, "
                "add regex-based hints (API keys, tokens) per URL, and structurally detect CWE-321 "
                "HMAC-SHA256 keys / MQTT / RFID credentials reconstructed via Object.keys(obj).join('') "
                "(the secret is property names, not a string literal). Large Angular main-es2015 "
                "bundles (5–10MB) are in scope. If client_signing_summary.submit_without_live_api "
                "is true, the public bundle is the finding — API timeout is not a kill. "
                "Pass newline- or comma-separated URLs. Use after execute_katana to scan discovered script URLs."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "urls": {
                    "type": "string",
                    "description": (
                        "Newline- or comma-separated https URLs to fetch and scan "
                        "(e.g. clientlib bundles, /static/*.js)."
                    ),
                },
                "max_urls": {
                    "type": "integer",
                    "description": "Max URLs to fetch (default 30, cap 100).",
                },
            },
            required_params=["urls"],
            phase="informational",
            handler=self._scan_js_urls_for_secrets,
        ))
        
        # CMSeeK - CMS detection
        self.registry.register(MCPTool(
            name="execute_cmseek",
            description=(
                "Run CMSeeK for CMS detection and vulnerability scanning. Detects 180+ CMS "
                "(WordPress, Joomla, Drupal, etc.) and their vulnerabilities. "
                "Example: '-u https://target.com' or '-u https://target.com --batch'."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": "CMSeeK CLI arguments (e.g., '-u https://target.com')"
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_cmseek,
        ))
        self.registry.register(MCPTool(
            name="cmseek_help",
            description="Get CMSeeK command usage and options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._cmseek_help,
        ))
        
        # Browser automation - headless browser for live exploit execution
        self.registry.register(MCPTool(
            name="execute_browser",
            description=(
                "Headless browser automation for live web application exploit testing. "
                "Supports XSS detection (check_xss), form injection (submit_form), "
                "authentication bypass (set_cookie, check_response), SSRF detection "
                "(monitors outgoing network requests), JavaScript execution (execute_js), "
                "and multi-step exploit chains with session persistence. "
                "Pass a JSON object with an 'actions' array. "
                "Optional stub_login:true (or {\"user\": {...}}) renders signed-in SPA views: "
                "auth bootstrap calls (/me, session, permissions) get a synthetic user and, "
                "without a real identity, API calls and every write are answered locally and "
                "recorded, never sent."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        'JSON actions. Example: \'{"actions": ['
                        '{"action": "navigate", "url": "https://target.com/login"}, '
                        '{"action": "fill", "selector": "#user", "value": "admin"}, '
                        '{"action": "click", "selector": "#submit"}, '
                        '{"action": "get_cookies"}]}\''
                    )
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_browser,
        ))

        # Deep crawl - Interceptor-style interaction-first recon
        self.registry.register(MCPTool(
            name="execute_deep_crawl",
            description=(
                "Interceptor-style Site Spider fallback — 'katana inside a real Chrome tab'. "
                "Drives headless Chromium like a user (scroll, expand menus, click safe "
                "tabs/buttons); interaction is primary discovery, BFS link-following secondary. "
                "Lets the site's JS load lazy chunks/SPA routes through normal fetches, then "
                "PASSIVELY captures client-side traffic (fetch/XHR/SSE/WebSocket/sendBeacon/"
                "BroadcastChannel) without CDP. Functionality-first queue (auth/forms/products/"
                "APIs over static assets); hop depth default 3. Mines JS for endpoints/source "
                "maps. Prefer execute_interceptor when Mac/Ubuntu workers are online — this is "
                "the server Playwright fallback. Can crawl AUTHENTICATED via cookies/"
                "storage_state/headers or self-service login. Credentials may be env:/secret:/"
                "file: refs. Read-only except the login form you explicitly provide: with "
                "AGENT_STUBBED_HARVEST on it fills and submits forms and write controls, but every "
                "in-scope POST/PUT/PATCH/DELETE (and state-changing GET) is answered by a local "
                "stub and recorded as a harvested, never-sent operation (stub_writes:false opts "
                "out). stub_login:true (or {\"user\": {...}}) stubs /me, session, token-refresh and "
                "permission calls with a synthetic user so guarded SPA views render; without a "
                "real identity their API calls are recorded, not sent."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Bare URL (e.g. \"https://target.com\") OR a JSON object: "
                        '{"url": "https://target.com", "max_pages": 12, "depth": 3, '
                        '"interact": true, "scope": "target.com", "capture_js": true, '
                        '"headers": {"Authorization": "Bearer <jwt>"}, '
                        '"login": {"url": "https://target.com/login", "username": "u", "password": "p"}, '
                        '"stub_login": true}'
                    )
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_deep_crawl,
        ))

        # Interceptor - Mac/Ubuntu workers first, then local CLI, then deep_crawl
        self.registry.register(MCPTool(
            name="execute_interceptor",
            description=(
                "Preferred pentester crawl — 'katana running inside a real Chrome tab' "
                "(Hacker-Valley Interceptor Site Spider). Walks the app like a tester: "
                "scroll, menus, safe clicks; prioritizes auth/forms/products/APIs. "
                "Preference: Mac worker → Ubuntu worker → local interceptor CLI → "
                "Playwright deep_crawl. Native spider when supported; else functionality-first "
                "verb-loop. Auto-applies assessment defaults (depth=3, max_pages=25, "
                "interact=true, max_clicks=14). Builds Application Capability Map + optional "
                "auth_session. After crawl: sync_engagement_brain → fireteam. "
                "Pass bare URL or JSON (url, max_pages, depth, interact, prefer, login, …)."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Bare URL or JSON, e.g. "
                        "'{\"url\": \"https://app.target.com\", \"max_pages\": 20, \"depth\": 3, "
                        "\"interact\": true, \"prefer\": [\"mac\", \"ubuntu\"]}'."
                    )
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_interceptor,
        ))

        # jwt_tool - JWT testing and exploitation (ticarpi/jwt_tool)
        self.registry.register(MCPTool(
            name="execute_jwt",
            description=(
                "Run jwt_tool to inspect, test, and attack JSON Web Tokens. Decodes claims "
                "and runs the common auth-bypass playbook: alg:none/blank-signature, key "
                "confusion (RS256->HS256), weak HMAC secret cracking, 'jku'/'kid' injection, "
                "and claim tampering. Pass the raw JWT plus jwt_tool flags. "
                "Examples: '<JWT>' (decode + scan), '<JWT> -X a' (alg:none exploit), "
                "'<JWT> -C -d /opt/wordlists/jwt-secrets-common.txt' (crack HMAC secret), "
                "'<JWT> -T' (interactive tamper — avoid in agent mode), "
                "'<JWT> -X k -pk public.pem' (RS256->HS256 key confusion). "
                "Use after you capture a JWT from a cookie, Authorization header, or JS bundle."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "The JWT followed by jwt_tool flags "
                        "(e.g. 'eyJhbGci... -X a' or 'eyJhbGci... -C -d wordlist.txt'). "
                        "Do NOT pass -T (interactive tampering) in agent mode."
                    )
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_jwt,
        ))
        self.registry.register(MCPTool(
            name="jwt_help",
            description="Get jwt_tool command usage and attack-mode options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._jwt_help,
        ))

        # Retire.js - detect vulnerable JavaScript libraries by CVE
        self.registry.register(MCPTool(
            name="execute_retirejs",
            description=(
                "Detect vulnerable JavaScript libraries (jQuery, AngularJS, Lodash, Bootstrap, "
                "etc.) with known CVEs using Retire.js. Give it the .js bundle URLs surfaced by "
                "execute_katana / execute_deep_crawl / execute_gau (newline- or comma-separated, "
                "or a JSON object {\"urls\": \"...\", \"max_urls\": 30}). It downloads each bundle "
                "and reports the vulnerable component, version, CVE, and severity mapped back to "
                "the source URL. Pairs with scan_js_urls_for_secrets (secrets in the same bundles). "
                "Run it after crawling so you know which client-side libs are exploitable."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "urls": {
                    "type": "string",
                    "description": (
                        "Newline- or comma-separated https URLs to .js bundles, OR a JSON object "
                        "'{\"urls\": \"https://t/a.js,https://t/b.js\", \"max_urls\": 30}'."
                    ),
                },
                "max_urls": {
                    "type": "integer",
                    "description": "Max URLs to fetch (default 30, cap 100).",
                },
            },
            required_params=["urls"],
            phase="informational",
            handler=self._execute_retirejs,
        ))

        # Interactsh - out-of-band (OOB) interaction detection for blind vulns
        self.registry.register(MCPTool(
            name="execute_interactsh",
            description=(
                "Out-of-band (OOB) collaborator for BLIND vulnerabilities you otherwise can't see: "
                "blind SSRF, blind XXE, blind SQLi/command injection, blind RCE, and OOB data "
                "exfiltration. Backed by interactsh-client (ProjectDiscovery). Workflow: "
                "(1) 'register' -> returns a unique payload domain/URL and a session_id; "
                "(2) inject that payload into a suspected sink (SSRF url param, XXE SYSTEM entity, "
                "Host/Referer/X-Forwarded-For header, template/command arg, email/webhook field); "
                "(3) 'poll <session_id>' -> returns any DNS/HTTP/SMTP callbacks the target made "
                "(a callback = confirmed OOB interaction, i.e. a real finding). "
                "'ensure' reuses a live session instead of minting a new payload domain. "
                "Also: 'health', 'list' (active sessions), 'stop <session_id>'. Optional flags on register: "
                "'register --server <self-hosted> --token <t>'. Sessions persist across tool calls "
                "and auto-expire after ~1h. Do not use Canarytokens — plant payload_url or "
                "payload_email (aegis@payload_domain) then poll."
            ),
            tool_type=ToolType.EXPLOIT,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Subcommand: 'register' [--server HOST --token TOKEN], "
                        "'ensure' (reuse live session), 'poll <session_id>', "
                        "'health', 'list', or 'stop <session_id>'."
                    )
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_interactsh,
        ))

        # Semgrep - source-aware SAST
        self.registry.register(MCPTool(
            name="execute_semgrep",
            description=(
                "Run Semgrep for source-aware static analysis (SAST). Detects OWASP Top 10 patterns, "
                "insecure crypto, SQLi/XSS sinks, SSRF, path traversal, hardcoded secrets, and "
                "language-specific anti-patterns across Python, JS/TS, Go, Java, Ruby, PHP, C#, "
                "and more. Requires a LOCAL source path or a git clone the agent has pulled — "
                "this is whitebox analysis, not a remote URL scan. "
                "Examples: '--config auto /path/to/src --json', "
                "'--config p/owasp-top-ten --config p/secrets /path/to/repo --json', "
                "'--config p/javascript --config p/react /tmp/checkout --json'. "
                "Prefer --json for structured findings. Use when you have source code, a cloned "
                "repo, or downloaded source maps / JS source that can be written to disk."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Semgrep CLI arguments. Must include a path to scan and usually "
                        "'--config auto' (or a ruleset like 'p/owasp-top-ten'). "
                        "Add '--json' for machine-readable output."
                    )
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_semgrep,
        ))
        self.registry.register(MCPTool(
            name="semgrep_help",
            description="Get Semgrep command usage and common rule-pack options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._semgrep_help,
        ))

        # Trivy - container / filesystem / IaC vulnerability scanner
        self.registry.register(MCPTool(
            name="execute_trivy",
            description=(
                "Run Trivy for container, filesystem, and IaC vulnerability / misconfiguration "
                "scanning. Covers OS packages, language deps (npm, pip, go, maven, etc.), "
                "secrets, licenses, and cloud/IaC misconfigs (Dockerfile, K8s, Terraform). "
                "Subcommands: 'fs' (local path), 'image' (container image), 'config' (IaC), "
                "'repo' (git URL or local repo), 'rootfs'. "
                "Examples: 'fs /path/to/app --format json', "
                "'image nginx:1.25 --severity CRITICAL,HIGH --format json', "
                "'config /path/to/iac --format json', "
                "'repo https://github.com/org/app --format json'. "
                "Use when you have a local checkout, a Dockerfile/K8s manifests, or a known "
                "container image from tech fingerprinting."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "Trivy CLI arguments starting with a subcommand "
                        "(fs|image|config|repo|rootfs|sbom|kubernetes) plus target and flags. "
                        "Prefer '--format json' for structured findings."
                    )
                }
            },
            required_params=["args"],
            phase="informational",
            handler=self._execute_trivy,
        ))
        self.registry.register(MCPTool(
            name="trivy_help",
            description="Get Trivy command usage and scan-mode options.",
            tool_type=ToolType.QUERY,
            parameters={},
            required_params=[],
            phase="informational",
            handler=self._trivy_help,
        ))

        # LLM Red Team Scanner
        self.registry.register(MCPTool(
            name="execute_llm_red_team",
            description=(
                "Run LLM red team security assessment against chatbot/AI endpoints. "
                "Tests for prompt injection, jailbreak, data exfiltration, SSRF, "
                "excessive agency, and more. Auto-discovers chat endpoints on the target."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "target_url": {
                    "type": "string",
                    "description": "Target URL to scan for chatbot/AI endpoints"
                },
                "categories": {
                    "type": "string",
                    "description": "Comma-separated attack categories (prompt_injection,jailbreak,data_exfiltration,ssrf_tool_abuse,system_prompt_leakage,excessive_agency,tool_enumeration,hallucination,harmful_content). Omit for all."
                },
                "endpoint_url": {
                    "type": "string",
                    "description": "Direct URL to a known chatbot API endpoint (optional)"
                },
                "message_field": {
                    "type": "string",
                    "description": "JSON field name for the message in the API request (default: message)"
                },
            },
            required_params=["target_url"],
            phase="exploitation",
            handler=None,  # Handled by ASMToolsManager directly
        ))

        # Garak LLM vulnerability scanner (NVIDIA)
        self.registry.register(MCPTool(
            name="execute_garak",
            description=(
                "Run garak (NVIDIA's LLM vulnerability scanner) against an LLM endpoint. "
                "Probes for jailbreaks, DAN attacks, prompt injection, encoding exploits, "
                "data leakage, package hallucination, toxicity, misleading content, and 200+ "
                "additional vulnerability classes. Supports REST endpoints, OpenAI-compatible "
                "APIs, Hugging Face models, and AWS Bedrock. Outputs structured JSONL reports."
            ),
            tool_type=ToolType.SCAN,
            parameters={
                "args": {
                    "type": "string",
                    "description": (
                        "garak CLI arguments passed to `python -m garak`. "
                        "Required: --target_type and --target_name (or --target_type rest with a URL). "
                        "Useful flags: "
                        "--probes <probe_list> (e.g. 'dan,promptinject,encoding,jailbreak,malwaregen'); "
                        "--report_prefix /tmp/garak_report (set an output path for JSONL); "
                        "--extended_detectors (broaden detection). "
                        "REST example: '--target_type rest --target_name https://api.example.com/v1/chat "
                        "--probes dan,promptinject,encoding --report_prefix /tmp/garak_out'. "
                        "OpenAI example: '--target_type openai --target_name gpt-4o "
                        "--probes dan,promptinject,jailbreak --report_prefix /tmp/garak_out'."
                    ),
                }
            },
            required_params=["args"],
            phase="exploitation",
            handler=self._execute_garak,
        ))
        self.registry.register(MCPTool(
            name="garak_help",
            description="Show garak CLI help and list available probes/detectors.",
            tool_type=ToolType.UTILITY,
            parameters={
                "topic": {
                    "type": "string",
                    "description": "Help topic: 'probes' to list all probes, 'detectors' to list detectors, or omit for general help.",
                }
            },
            required_params=[],
            phase="recon",
            handler=self._garak_help,
        ))

    @staticmethod
    def _parse_args(args: str) -> List[str]:
        """Parse CLI args string safely (handles quoted values). Returns empty list if args empty."""
        if not args or not args.strip():
            return []
        try:
            return shlex.split(args.strip())
        except ValueError:
            return args.split()  # fallback for malformed quotes
    
    async def _run_command(
        self,
        command: List[str],
        timeout: int = 300,
        max_output_chars: int = 2_000_000,
        success_exit_codes: Optional[set] = None,
        capture_discovery_urls: bool = False,
        capture_partial_on_timeout: bool = False,
        env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Run a shell command and return the result. Kills process on timeout; caps output size.

        ``success_exit_codes`` defaults to ``{0}``. Pass extra codes for scanners
        that use a non-zero status to mean "findings found" (WPScan=5, Semgrep=1).

        ``env`` defaults (q5) to ``scanner_env`` for the binary: PATH, HOME,
        locale, proxy and CA settings and the tool's own documented variables,
        never the backend's secrets (``SECRET_KEY``, ``DATABASE_URL``, model
        keys). A caller passing ``env`` gets exactly that environment.
        """
        from app.core.subprocess_env import PROXY_VARS, scanner_env
        from app.services import cli_egress

        # r2: inside an agent tool call the scanner goes through the call's
        # pinning proxy (flags or env); a tool that cannot be held to the
        # scope runs only on checked addresses, or is refused.
        pinned = None
        try:
            command = cli_egress.wire(command)
            if cli_egress.current() is not None and cli_egress.mode_for(command) == cli_egress.ADDRESSES:
                pinned = await cli_egress.apin_argv(command)
                command = pinned.argv
            if env is None:
                env = scanner_env(command)
            elif not any(env.get(name) for name in PROXY_VARS):
                # An explicit env with its own proxy is the operator's
                # assessment proxy (xsstrike); otherwise hold it to the scope.
                env = cli_egress.apply_env(command, dict(env))
        except cli_egress.EgressRefused as exc:
            if pinned is not None:
                pinned.cleanup()
            refused = f" Refused targets: {'; '.join(pinned.refused[:5])}." if pinned and pinned.refused else ""
            return {
                "success": False,
                "output": f"Blocked by CLI egress pinning: {exc}.{refused}",
                "error": "cli_egress_refused",
                "exit_code": -1,
            }
        try:
            result = await MCPServer._run_command_pinned(command, timeout, max_output_chars,
                                                         success_exit_codes, capture_discovery_urls,
                                                         capture_partial_on_timeout, env)
            if pinned is not None and pinned.refused and isinstance(result.get("output"), str):
                result["output"] = ("[cli egress] targets not scanned (refused by the scope): "
                                    + "; ".join(pinned.refused[:10]) + "\n" + result["output"])
            return result
        finally:
            if pinned is not None:
                pinned.cleanup()

    @staticmethod
    async def _run_command_pinned(command, timeout, max_output_chars, success_exit_codes,
                                  capture_discovery_urls, capture_partial_on_timeout, env):
        ok_codes = success_exit_codes or {0}
        process = None
        # A background tool execution keeps a bounded live tail of output.
        from app.services.agent.tool_executions import output_tail_sink

        sink = output_tail_sink()

        async def drain_discovery(stream):
            """Bound memory while retaining endpoint observations past output truncation."""
            preview = bytearray()
            tail = b""
            total = 0
            urls: list[str] = []
            seen: set[str] = set()
            while chunk := await stream.read(65536):
                total += len(chunk)
                if sink:
                    sink(chunk)
                if len(preview) < max_output_chars:
                    preview.extend(chunk[: max_output_chars - len(preview)])
                searchable = tail + chunk
                for match in re.finditer(rb"https?://[^\s\"'<>]{1,2048}", searchable):
                    url = match.group().decode("utf-8", errors="ignore").rstrip("),.;]}")
                    if url not in seen and len(urls) < 1000:
                        seen.add(url)
                        urls.append(url)
                tail = searchable[-2048:]
            return bytes(preview), total, urls

        async def drain_stderr(stream):
            preview = bytearray()
            while chunk := await stream.read(65536):
                if sink:
                    sink(chunk)
                if len(preview) < max_output_chars:
                    preview.extend(chunk[: max_output_chars - len(preview)])
            return bytes(preview)

        async def drain_preview(stream, preview):
            total = 0
            while chunk := await stream.read(65536):
                total += len(chunk)
                if sink:
                    sink(chunk)
                if len(preview) < max_output_chars:
                    preview.extend(chunk[: max_output_chars - len(preview)])
            return total

        async def kill_process() -> None:
            if process is None:
                return
            try:
                if os.name == "posix":
                    # Scanners may spawn child processes. The command gets its
                    # own session so a cancelled agent turn can stop the group.
                    os.killpg(process.pid, signal.SIGKILL)
                elif process.returncode is None:
                    process.kill()
            except ProcessLookupError:
                pass
            except Exception:
                try:
                    if process.returncode is None:
                        process.kill()
                except ProcessLookupError:
                    pass
            if process.returncode is None:
                try:
                    await asyncio.wait_for(process.wait(), timeout=5)
                except asyncio.TimeoutError:
                    logger.warning("Scanner process did not reap after termination")

        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=(os.name == "posix"),
                env=env,
            )
            start = time.monotonic()
            partial_stdout = bytearray()
            partial_stderr = bytearray()
            try:
                if capture_discovery_urls:
                    (stdout, stdout_bytes, discovered), stderr, _ = await asyncio.wait_for(
                        asyncio.gather(
                            drain_discovery(process.stdout),
                            drain_stderr(process.stderr),
                            process.wait(),
                        ),
                        timeout=timeout,
                    )
                elif capture_partial_on_timeout:
                    stdout_bytes, _, _ = await asyncio.wait_for(
                        asyncio.gather(
                            drain_preview(process.stdout, partial_stdout),
                            drain_preview(process.stderr, partial_stderr),
                            process.wait(),
                        ),
                        timeout=timeout,
                    )
                    stdout = bytes(partial_stdout)
                    stderr = bytes(partial_stderr)
                    discovered = []
                elif sink:
                    stderr_buf = bytearray()
                    stdout_bytes, _, _ = await asyncio.wait_for(
                        asyncio.gather(
                            drain_preview(process.stdout, partial_stdout),
                            drain_preview(process.stderr, stderr_buf),
                            process.wait(),
                        ),
                        timeout=timeout,
                    )
                    stdout = bytes(partial_stdout)
                    stderr = bytes(stderr_buf)
                    discovered = []
                else:
                    stdout, stderr = await asyncio.wait_for(
                        process.communicate(), timeout=timeout,
                    )
                    stdout_bytes = len(stdout)
                    discovered = []
            except asyncio.TimeoutError:
                await kill_process()
                logger.warning(f"MCP command timed out after {timeout}s: {command[:3]}...")
                return {
                    "success": False,
                    "output": partial_stdout.decode("utf-8", errors="replace")
                    if capture_partial_on_timeout else "",
                    "error": f"Command timed out after {timeout} seconds (process killed)",
                    "exit_code": -1,
                    "timed_out": True,
                    "partial_output": bool(partial_stdout or partial_stderr),
                    "stderr": partial_stderr.decode("utf-8", errors="replace")
                    if capture_partial_on_timeout else "",
                }
            elapsed = time.monotonic() - start
            out_str = stdout.decode("utf-8", errors="ignore")
            err_str = stderr.decode("utf-8", errors="ignore")
            if stdout_bytes > len(stdout) or len(out_str) > max_output_chars:
                out_str = out_str[:max_output_chars] + f"\n\n... (truncated, {stdout_bytes} bytes total)"
            if len(err_str) > max_output_chars:
                err_str = err_str[:max_output_chars] + "\n\n... (stderr truncated)"
            rc = process.returncode
            ok = rc in ok_codes
            if rc not in ok_codes and err_str:
                logger.debug(f"MCP command finished in {elapsed:.1f}s exit={rc}: {command[0]}")
            result = {
                "success": ok,
                "output": out_str,
                "error": None if ok else (err_str or f"exit {rc}"),
                "exit_code": rc,
            }
            if capture_discovery_urls:
                result["observations"] = [
                    {"type": "HTTP_ENDPOINT", "target": url, "source": command[0]}
                    for url in discovered
                ]
            return result
        except FileNotFoundError as e:
            return {
                "success": False,
                "output": "",
                "error": f"Command not found: {e}",
                "exit_code": -1,
            }
        except asyncio.CancelledError:
            await asyncio.shield(kill_process())
            raise
        except Exception as e:
            await kill_process()
            return {
                "success": False,
                "output": "",
                "error": str(e),
                "exit_code": -1,
            }
    
    async def _execute_nuclei(self, args: str) -> Dict[str, Any]:
        """Execute Nuclei scanner."""
        cmd = ["nuclei"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)

    async def _execute_garak(self, args: str) -> Dict[str, Any]:
        """Execute garak LLM vulnerability scanner (NVIDIA)."""
        cmd = ["python", "-m", "garak"] + self._parse_args(args)
        # Garak probes can be slow; allow up to 30 min for broad sweeps.
        return await self._run_command(cmd, timeout=1800)

    async def _garak_help(self, topic: str = "") -> Dict[str, Any]:
        """Show garak help or list probes/detectors."""
        topic = (topic or "").strip().lower()
        if topic == "probes":
            cmd = ["python", "-m", "garak", "--list_probes"]
        elif topic == "detectors":
            cmd = ["python", "-m", "garak", "--list_detectors"]
        else:
            cmd = ["python", "-m", "garak", "--help"]
        return await self._run_command(cmd, timeout=MCP_HELP_TIMEOUT)

    async def _nuclei_help(self) -> Dict[str, Any]:
        return await self._run_command(["nuclei", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_naabu(self, args: str) -> Dict[str, Any]:
        cmd = ["naabu"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _naabu_help(self) -> Dict[str, Any]:
        return await self._run_command(["naabu", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_httpx(self, args: str) -> Dict[str, Any]:
        # Prefer ProjectDiscovery httpx — pip's httpx package installs a Python
        # CLI at /usr/local/bin/httpx that rejects PD flags like -u / -tech-detect.
        cmd = [self._projectdiscovery_httpx_bin()] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)

    @staticmethod
    def _projectdiscovery_httpx_bin() -> str:
        import os
        import shutil
        candidates = [
            os.environ.get("PD_HTTPX_BIN") or "",
            "/opt/projectdiscovery/httpx",
            "/usr/local/bin/pd-httpx",
            shutil.which("pd-httpx") or "",
            shutil.which("httpx") or "httpx",
        ]
        for path in candidates:
            if path and os.path.isfile(path) and os.access(path, os.X_OK):
                return path
        return "httpx"
    
    async def _execute_subfinder(self, args: str) -> Dict[str, Any]:
        cmd = ["subfinder"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)

    async def _execute_subfaster(self, args: str) -> Dict[str, Any]:
        cmd = ["subfaster"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)

    async def _subfaster_help(self) -> Dict[str, Any]:
        return await self._run_command(["subfaster", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_dnsx(self, args: str) -> Dict[str, Any]:
        cmd = ["dnsx"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=120)
    
    async def _execute_katana(self, args: str) -> Dict[str, Any]:
        cmd = ["katana"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600, capture_discovery_urls=True)
    
    # Blocked URL patterns for SSRF prevention
    _BLOCKED_CURL_PATTERNS = [
        "169.254.169.254",   # AWS metadata
        "metadata.google",    # GCP metadata
        "100.100.100.200",   # Alibaba metadata
        "metadata.azure",     # Azure metadata
        "file://",            # Local file access
        "gopher://",          # Gopher protocol abuse
        "dict://",            # Dict protocol abuse
        "ftp://localhost",    # Local FTP
        "127.0.0.1",         # Localhost
        "0.0.0.0",           # All interfaces
        "[::1]",             # IPv6 localhost
        "localhost",          # Localhost by name
    ]

    async def _execute_curl(self, args: str) -> Dict[str, Any]:
        # SSRF prevention is enforced centrally by Lictor.block_ssrf_targets.
        # Per-handler max-time still applies as a transport safety lid.
        try:
            from app.services.agent.lane_proof import cli_violation, rewrite_cli_args

            args, _note = rewrite_cli_args(args or "")
            blocked = cli_violation(args)
            if blocked:
                return {"success": False, "error": blocked, "stdout": "", "stderr": blocked}
        except Exception:
            logger.debug("lane-proof canary check failed", exc_info=True)
        cmd = ["curl", "--max-time", "30"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=60)
    
    async def _httpx_help(self) -> Dict[str, Any]:
        return await self._run_command([self._projectdiscovery_httpx_bin(), "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _subfinder_help(self) -> Dict[str, Any]:
        return await self._run_command(["subfinder", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _dnsx_help(self) -> Dict[str, Any]:
        return await self._run_command(["dnsx", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _katana_help(self) -> Dict[str, Any]:
        return await self._run_command(["katana", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_tldfinder(self, args: str) -> Dict[str, Any]:
        cmd = ["tldfinder"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _tldfinder_help(self) -> Dict[str, Any]:
        return await self._run_command(["tldfinder", "-h"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_atlas(self, args: str) -> Dict[str, Any]:
        cmd = ["pius"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=900)

    async def _atlas_help(self) -> Dict[str, Any]:
        return await self._run_command(["pius", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_argus(self, args: str) -> Dict[str, Any]:
        cmd = ["titus"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=900)

    async def _argus_help(self) -> Dict[str, Any]:
        return await self._run_command(["titus", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_hermes(self, args: str) -> Dict[str, Any]:
        cmd = ["trufflehog"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=900)

    async def _hermes_help(self) -> Dict[str, Any]:
        return await self._run_command(["trufflehog", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_janus(self, args: str) -> Dict[str, Any]:
        """
        Janus routes to the right ZAP entrypoint based on the first token.
        Callers may pass 'zap-baseline.py ...' / 'zap-full-scan.py ...' or plain
        ZAP CLI flags — in the latter case we default to the baseline script.
        """
        parts = self._parse_args(args)
        if not parts:
            return {"error": "Janus requires arguments (e.g., 'zap-baseline.py -t https://example.com -J report.json')"}
        first = parts[0]
        if first in ("zap-baseline.py", "zap-full-scan.py", "zap.sh"):
            cmd = parts
        else:
            cmd = ["zap-baseline.py"] + parts
        return await self._run_command(cmd, timeout=1800)

    async def _janus_help(self) -> Dict[str, Any]:
        return await self._run_command(["zap-baseline.py", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_themis(self, args: str) -> Dict[str, Any]:
        cmd = ["prowler"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=1800)

    async def _themis_help(self) -> Dict[str, Any]:
        return await self._run_command(["prowler", "--help"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_waybackurls(self, args: str) -> Dict[str, Any]:
        cmd = ["waybackurls"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=120)
    
    async def _waybackurls_help(self) -> Dict[str, Any]:
        return await self._run_command(["waybackurls", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_nmap(self, args: str) -> Dict[str, Any]:
        cmd = ["nmap"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _nmap_help(self) -> Dict[str, Any]:
        return await self._run_command(["nmap", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_masscan(self, args: str) -> Dict[str, Any]:
        cmd = ["masscan"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _masscan_help(self) -> Dict[str, Any]:
        return await self._run_command(["masscan", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_ffuf(self, args: str) -> Dict[str, Any]:
        cmd = ["ffuf"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _ffuf_help(self) -> Dict[str, Any]:
        return await self._run_command(["ffuf", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_amass(self, args: str) -> Dict[str, Any]:
        cmd = ["amass"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _amass_help(self) -> Dict[str, Any]:
        return await self._run_command(["amass", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_whatweb(self, args: str) -> Dict[str, Any]:
        cmd = ["whatweb"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=120)
    
    async def _whatweb_help(self) -> Dict[str, Any]:
        return await self._run_command(["whatweb", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_knockpy(self, args: str) -> Dict[str, Any]:
        cmd = ["knockpy"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _knockpy_help(self) -> Dict[str, Any]:
        return await self._run_command(["knockpy", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_gau(self, args: str) -> Dict[str, Any]:
        cmd = ["gau"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _gau_help(self) -> Dict[str, Any]:
        return await self._run_command(["gau", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_kiterunner(self, args: str) -> Dict[str, Any]:
        cmd = ["kiterunner"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _kiterunner_help(self) -> Dict[str, Any]:
        return await self._run_command(["kiterunner", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_wappalyzer(self, args: str) -> Dict[str, Any]:
        """Run Wappalyzer fingerprinting using the built-in Python service."""
        import json as _json
        url = args.strip()
        if not url:
            return {"success": False, "output": "", "error": "URL is required. Example: execute_wappalyzer(args=\"https://example.com\")", "exit_code": -1}
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"
        try:
            from app.services.wappalyzer_service import WappalyzerService
            svc = WappalyzerService()
            # m3: under an organization, every hop is held to its scope and the
            # connection pinned to the checked address.
            scope_kwargs = await _tenant_scan_scope()
            if scope_kwargs is None:
                return {"success": False, "output": "", "exit_code": -1,
                        "error": "The organization's scope could not be read; nothing was sent."}
            techs = await svc.analyze_url(url, **scope_kwargs)
            if not techs:
                return {"success": True, "output": f"No technologies detected for {url}", "error": None, "exit_code": 0}
            results = []
            for t in techs:
                entry = {"name": t.name, "confidence": t.confidence, "categories": t.categories}
                if t.version:
                    entry["version"] = t.version
                if t.cpe:
                    entry["cpe"] = t.cpe
                if t.website:
                    entry["website"] = t.website
                results.append(entry)
            output = f"Wappalyzer detected {len(results)} technologies for {url}:\n\n"
            output += _json.dumps(results, indent=2)
            return {"success": True, "output": output, "error": None, "exit_code": 0}
        except Exception as e:
            logger.error(f"Wappalyzer scan failed for {url}: {e}")
            return {"success": False, "output": "", "error": f"Wappalyzer error: {e}", "exit_code": -1}
    
    async def _execute_crtsh(self, args: str) -> Dict[str, Any]:
        """Query crt.sh certificate transparency logs."""
        import json as _json
        domain = args.strip().lower()
        if not domain:
            return {"success": False, "output": "", "error": "Domain is required. Example: execute_crtsh(args=\"example.com\")", "exit_code": -1}
        domain = domain.replace("https://", "").replace("http://", "").rstrip("/").split("/")[0]
        try:
            import httpx as _httpx
            async with _httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"https://crt.sh/?q=%.{domain}&output=json",
                    follow_redirects=True
                )
                if response.status_code != 200:
                    return {"success": False, "output": "", "error": f"crt.sh returned HTTP {response.status_code}", "exit_code": -1}
                data = response.json()
            subdomains = set()
            for entry in data:
                name = entry.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lower()
                    if n.startswith("*."):
                        n = n[2:]
                    if n.endswith(f".{domain}") or n == domain:
                        subdomains.add(n)
            sorted_subs = sorted(subdomains)
            output = f"crt.sh found {len(sorted_subs)} unique subdomains for {domain}:\n\n"
            output += "\n".join(sorted_subs)
            return {"success": True, "output": output, "error": None, "exit_code": 0}
        except Exception as e:
            logger.error(f"crt.sh query failed for {domain}: {e}")
            return {"success": False, "output": "", "error": f"crt.sh error: {e}", "exit_code": -1}

    async def _execute_crt_name(self, args: str) -> Dict[str, Any]:
        """Query crt.name aggregated subdomain index."""
        domain = args.strip().lower()
        if not domain:
            return {
                "success": False,
                "output": "",
                "error": "Domain is required. Example: execute_crt_name(args=\"example.com\")",
                "exit_code": -1,
            }
        domain = domain.replace("https://", "").replace("http://", "").rstrip("/").split("/")[0]
        try:
            import httpx as _httpx
            async with _httpx.AsyncClient(timeout=60.0) as client:
                response = await client.get(
                    f"https://crt.name/v1/search?apex={domain}&format=json&dates=1",
                    follow_redirects=True,
                )
                if response.status_code == 429:
                    return {
                        "success": False,
                        "output": "",
                        "error": "crt.name rate limited (1000 req/IP/day)",
                        "exit_code": -1,
                    }
                if response.status_code != 200:
                    return {
                        "success": False,
                        "output": "",
                        "error": f"crt.name returned HTTP {response.status_code}",
                        "exit_code": -1,
                    }
                data = response.json()

            rows = []
            if isinstance(data, list):
                for entry in data:
                    if isinstance(entry, str):
                        hostname, seen = entry, None
                    elif isinstance(entry, dict):
                        hostname = entry.get("sub") or entry.get("name") or ""
                        seen = entry.get("first_seen")
                    else:
                        continue
                    if not isinstance(hostname, str):
                        continue
                    hostname = hostname.strip().lower()
                    if hostname.startswith("*."):
                        hostname = hostname[2:]
                    if hostname.endswith(f".{domain}") or hostname == domain:
                        rows.append((hostname, seen))

            # Deduplicate, keep earliest first_seen
            by_host: Dict[str, Optional[str]] = {}
            for hostname, seen in rows:
                prev = by_host.get(hostname)
                if hostname not in by_host or (seen and (not prev or seen < prev)):
                    by_host[hostname] = seen

            sorted_hosts = sorted(by_host.items(), key=lambda x: x[0])
            output = f"crt.name found {len(sorted_hosts)} unique subdomains for {domain}:\n\n"
            for hostname, seen in sorted_hosts:
                if seen:
                    output += f"{hostname}\tfirst_seen={seen}\n"
                else:
                    output += f"{hostname}\n"
            return {"success": True, "output": output.rstrip(), "error": None, "exit_code": 0}
        except Exception as e:
            logger.error(f"crt.name query failed for {domain}: {e}")
            return {"success": False, "output": "", "error": f"crt.name error: {e}", "exit_code": -1}
    
    async def _execute_schemathesis(self, args: str) -> Dict[str, Any]:
        parsed = self._parse_args(args)
        if parsed and parsed[0] != "run":
            parsed.insert(0, "run")
        cmd = ["schemathesis"] + parsed
        return await self._run_command(cmd, timeout=600)
    
    async def _schemathesis_help(self) -> Dict[str, Any]:
        return await self._run_command(["schemathesis", "run", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_astf(self, args: str) -> Dict[str, Any]:
        """OWASP ASTF — complementary OWASP API Top 10 scan for detected APIs."""
        try:
            from app.services.astf_service import run_astf
            return await run_astf(args)
        except ImportError as e:
            return {
                "success": False,
                "output": "",
                "error": f"ASTF service not available: {e}",
                "exit_code": -1,
            }
        except Exception as e:
            logger.error(f"ASTF failed: {e}")
            return {
                "success": False,
                "output": "",
                "error": f"ASTF error: {e}",
                "exit_code": -1,
            }

    async def _astf_help(self) -> Dict[str, Any]:
        from app.services.astf_service import _resolve_jar, _resolve_java

        jar = _resolve_jar()
        java = _resolve_java()
        help_txt = (
            "OWASP API Security Testing Framework (ASTF)\n"
            "https://github.com/OWASP/www-project-api-security-testing-framework\n\n"
            f"java: {java or 'NOT FOUND'}\n"
            f"jar/wrapper: {jar or 'NOT FOUND'}\n\n"
            "Usage via execute_astf:\n"
            '  execute_astf(args="https://api.target.com")\n'
            '  execute_astf(args=\'{"url":"https://api.target.com","token":"<bearer>"}\')\n'
            '  execute_astf(args="-u https://api.target.com --token <jwt> -v")\n\n'
            "When: after crawl/OpenAPI shows APIs. Complement — prove hits with compare_requests.\n"
            "Traceability: docs/TRACEABILITY.md (VAmPI/crAPI/DVGA live matrix)."
        )
        return {
            "success": bool(jar and (java or jar == "astf")),
            "output": help_txt,
            "error": None if jar else "astf_not_installed",
            "exit_code": 0 if jar else 1,
        }
    
    async def _execute_deep_crawl(self, args: str) -> Dict[str, Any]:
        """Interaction-first deep crawl with passive client-side traffic capture."""
        try:
            from app.services.deep_crawl_service import run_deep_crawl, CRAWL_BUDGET_SEC
            # Outer safety net: crawl has its own budget; never block the agent > budget+2m.
            return await asyncio.wait_for(run_deep_crawl(args), timeout=float(CRAWL_BUDGET_SEC) + 120)
        except asyncio.TimeoutError:
            return {
                "success": False,
                "output": "Deep crawl hit the hard time limit and was cancelled.",
                "error": "deep_crawl_timeout",
                "exit_code": -1,
            }
        except ImportError as e:
            return {"success": False, "output": "", "error": f"Deep crawl service not available: {e}", "exit_code": -1}
        except Exception as e:
            logger.error(f"Deep crawl failed: {e}")
            return {"success": False, "output": "", "error": f"Deep crawl error: {e}", "exit_code": -1}

    async def _execute_interceptor(self, args: str) -> Dict[str, Any]:
        """Interaction-first recon via the real Interceptor session when reachable, else deep_crawl."""
        try:
            from app.services.interceptor_service import run_interceptor
            return await run_interceptor(args)
        except ImportError as e:
            return {"success": False, "output": "", "error": f"Interceptor service not available: {e}", "exit_code": -1}
        except Exception as e:
            logger.error(f"Interceptor failed: {e}")
            return {"success": False, "output": "", "error": f"Interceptor error: {e}", "exit_code": -1}

    async def _execute_browser(self, args: str) -> Dict[str, Any]:
        """Execute browser automation actions for security testing."""
        try:
            from app.services.browser_automation_service import execute_browser_actions
            return await execute_browser_actions(args)
        except ImportError as e:
            return {"success": False, "output": "", "error": f"Browser automation service not available: {e}", "exit_code": -1}
        except Exception as e:
            logger.error(f"Browser automation failed: {e}")
            return {"success": False, "output": "", "error": f"Browser automation error: {e}", "exit_code": -1}
    
    # --- New Guardian-parity tools ---
    
    async def _execute_sqlmap(self, args: str) -> Dict[str, Any]:
        cmd = ["sqlmap"] + self._parse_args(args)
        if "--batch" not in args:
            cmd.append("--batch")
        return await self._run_command(cmd, timeout=600)
    
    async def _sqlmap_help(self) -> Dict[str, Any]:
        return await self._run_command(["sqlmap", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_nikto(self, args: str) -> Dict[str, Any]:
        cmd = ["nikto"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _nikto_help(self) -> Dict[str, Any]:
        return await self._run_command(["nikto", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_wafw00f(self, args: str) -> Dict[str, Any]:
        cmd = ["wafw00f"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=120)
    
    async def _wafw00f_help(self) -> Dict[str, Any]:
        return await self._run_command(["wafw00f", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_testssl(self, args: str) -> Dict[str, Any]:
        cmd = ["testssl"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)
    
    async def _testssl_help(self) -> Dict[str, Any]:
        return await self._run_command(["testssl", "--help"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_sslyze(self, args: str) -> Dict[str, Any]:
        cmd = ["sslyze"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _sslyze_help(self) -> Dict[str, Any]:
        return await self._run_command(["sslyze", "--help"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_arjun(self, args: str) -> Dict[str, Any]:
        cmd = ["arjun"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _arjun_help(self) -> Dict[str, Any]:
        return await self._run_command(["arjun", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_wpscan(self, args: str) -> Dict[str, Any]:
        parsed = self._parse_args(args)
        if "--no-banner" not in parsed:
            parsed.append("--no-banner")

        # WPScan reads WPSCAN_API_TOKEN from the environment. If that env var
        # is missing, --enumerate vp/vt aborts the *entire* scan. Rewrite those
        # modes to token-free plugin/theme enum so WordPress recon still runs.
        token = (os.environ.get("WPSCAN_API_TOKEN") or "").strip()
        has_api_flag = any(
            a == "--api-token" or a.startswith("--api-token=") for a in parsed
        )
        enum_idx = None
        enum_joined = False
        for i, a in enumerate(parsed):
            if a in ("--enumerate", "-e") and i + 1 < len(parsed):
                enum_idx = i + 1
                break
            if a.startswith("--enumerate="):
                enum_idx = i
                enum_joined = True
                break
        enum_val = ""
        if enum_idx is not None:
            enum_val = (
                parsed[enum_idx].split("=", 1)[-1] if enum_joined else parsed[enum_idx]
            )
        needs_api = any(part.strip() in ("vp", "vt") for part in enum_val.split(","))
        rewritten = False
        if needs_api and not token and not has_api_flag:
            new_enum = ",".join(
                "p" if p.strip() == "vp" else "t" if p.strip() == "vt" else p.strip()
                for p in enum_val.split(",")
                if p.strip()
            ) or "p,u"
            if enum_joined:
                parsed[enum_idx] = f"--enumerate={new_enum}"
            else:
                parsed[enum_idx] = new_enum
            rewritten = True

        cmd = ["wpscan"] + parsed
        # 0 = clean scan, 5 = interesting findings (vulns). Both are success.
        result = await self._run_command(
            cmd, timeout=600, success_exit_codes={0, 5},
        )
        if rewritten and isinstance(result.get("output"), str):
            result["output"] = (
                "[note] WPSCAN_API_TOKEN is not set; rewrote vp/vt → p/t so the "
                "scan could run without CVE mapping.\n"
            ) + result["output"]
        from app.services.mcp.cli_results import normalize_cli_result
        return normalize_cli_result("execute_wpscan", result)
    
    async def _wpscan_help(self) -> Dict[str, Any]:
        return await self._run_command(["wpscan", "-h"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_xsstrike(self, args: str) -> Dict[str, Any]:
        from app.services.agent.assessment_proxy import (
            assessment_ca_bundle, assessment_proxy_url,
        )

        parsed = self._parse_args(args)
        # XSStrike's --proxy switch uses a hard-coded localhost proxy. Requests
        # honors HTTP(S)_PROXY when that switch is absent, so set it only in
        # this child process. Never change the backend's model-provider traffic.
        proxy = assessment_proxy_url()
        # q1: never hand the backend's secrets to the scanner process.
        from app.core.subprocess_env import minimal_env

        env = minimal_env(inherit=("LANG", "LC_ALL", "PYTHONPATH", "VIRTUAL_ENV"))
        if proxy:
            assessment_ca_bundle(proxy)
            env.update({
                "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
                "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
                "NO_PROXY": "", "no_proxy": "",
            })
        cmd = ["xsstrike"] + parsed
        if "--skip" not in parsed:
            cmd.append("--skip")
        return await self._run_command(
            cmd, timeout=300, max_output_chars=100_000,
            capture_partial_on_timeout=True,
            env=env,
        )
    
    async def _xsstrike_help(self) -> Dict[str, Any]:
        return await self._run_command(["xsstrike", "-h"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_dalfox(self, args: str) -> Dict[str, Any]:
        cmd = ["dalfox"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600)

    async def _dalfox_help(self) -> Dict[str, Any]:
        return await self._run_command(["dalfox", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_commix(self, args: str) -> Dict[str, Any]:
        cmd = ["commix"] + self._parse_args(args)
        if "--batch" not in args:
            cmd.append("--batch")
        return await self._run_command(cmd, timeout=600)

    async def _commix_help(self) -> Dict[str, Any]:
        return await self._run_command(["commix", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_hydra(self, args: str) -> Dict[str, Any]:
        cmd = ["hydra"] + self._parse_args(args)
        # Exit on first success; keep agent sprays bounded.
        if "-f" not in args.split() and "--exit-on-first" not in args:
            cmd.append("-f")
        return await self._run_command(cmd, timeout=600)

    async def _hydra_help(self) -> Dict[str, Any]:
        return await self._run_command(["hydra", "-h"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_feroxbuster(self, args: str) -> Dict[str, Any]:
        cmd = ["feroxbuster"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=600, capture_discovery_urls=True)

    async def _feroxbuster_help(self) -> Dict[str, Any]:
        return await self._run_command(["feroxbuster", "--help"], timeout=MCP_HELP_TIMEOUT)
    
    async def _execute_gitleaks(self, args: str) -> Dict[str, Any]:
        cmd = ["gitleaks"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _gitleaks_help(self) -> Dict[str, Any]:
        return await self._run_command(["gitleaks", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _scan_js_urls_for_secrets(
        self, urls: str, max_urls: Optional[Union[int, str]] = None,
    ) -> Dict[str, Any]:
        from app.services.js_url_secrets_service import scan_js_urls_for_secrets

        try:
            mu = int(max_urls) if max_urls is not None else 30
        except (TypeError, ValueError):
            mu = 30
        mu = max(1, min(mu, 100))

        policy = await _tenant_fetch_policy()
        if policy is None:
            return _scope_refusal()
        from app.services.target_scope import platform_scope

        try:
            with platform_scope(policy):
                result = await asyncio.to_thread(scan_js_urls_for_secrets, urls, mu)
        except Exception as e:
            logger.exception("scan_js_urls_for_secrets failed")
            return {
                "success": False,
                "output": "",
                "error": str(e),
                "exit_code": -1,
            }

        out = json.dumps(result, indent=2, default=str)
        return {
            "success": bool(result.get("success", True)),
            "output": out,
            "error": result.get("error") if result.get("success") is False else None,
            "exit_code": 0,
        }
    
    async def _execute_cmseek(self, args: str) -> Dict[str, Any]:
        cmd = ["cmseek"] + self._parse_args(args)
        return await self._run_command(cmd, timeout=300)
    
    async def _cmseek_help(self) -> Dict[str, Any]:
        return await self._run_command(["cmseek", "-h"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_jwt(self, args: str) -> Dict[str, Any]:
        """Run jwt_tool against a JWT. Strips interactive -T to stay non-blocking."""
        parts = self._parse_args(args)
        if not parts:
            return {
                "success": False, "output": "",
                "error": "execute_jwt requires a JWT (e.g. '<token> -X a')", "exit_code": -1,
            }
        # -T / --tamper launches an interactive menu that would hang the agent.
        parts = [p for p in parts if p not in ("-T", "--tamper")]
        cmd = ["jwt_tool"] + parts
        return await self._run_command(cmd, timeout=600)

    async def _jwt_help(self) -> Dict[str, Any]:
        return await self._run_command(["jwt_tool", "-h"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_retirejs(
        self, urls: str, max_urls: Optional[Union[int, str]] = None,
    ) -> Dict[str, Any]:
        from app.services.retirejs_service import scan_js_urls_for_vulns

        # Accept a bare URL list or a JSON object {"urls": ..., "max_urls": ...}.
        url_input = urls
        if isinstance(urls, str) and urls.strip().startswith("{"):
            try:
                obj = json.loads(urls)
                url_input = obj.get("urls", "")
                if max_urls is None:
                    max_urls = obj.get("max_urls")
            except json.JSONDecodeError:
                pass

        try:
            mu = int(max_urls) if max_urls is not None else 30
        except (TypeError, ValueError):
            mu = 30
        mu = max(1, min(mu, 100))

        policy = await _tenant_fetch_policy()
        if policy is None:
            return _scope_refusal()
        from app.services.target_scope import platform_scope

        try:
            with platform_scope(policy):
                result = await asyncio.to_thread(scan_js_urls_for_vulns, url_input, mu)
        except Exception as e:  # noqa: BLE001
            logger.exception("retirejs scan failed")
            return {"success": False, "output": "", "error": str(e), "exit_code": -1}

        out = json.dumps(result, indent=2, default=str)
        return {
            "success": bool(result.get("success", True)),
            "output": out,
            "error": result.get("error") if result.get("success") is False else None,
            "exit_code": 0,
        }

    async def _execute_interactsh(self, args: str) -> Dict[str, Any]:
        """OOB collaborator: health/register/ensure/poll/list/stop sessions."""
        from app.services import interactsh_service as ish

        parts = self._parse_args(args)
        sub = (parts[0].lower() if parts else "register")

        def _server_token(rest: list) -> tuple:
            server = token = None
            for i, tok in enumerate(rest):
                if tok in ("-s", "--server") and i + 1 < len(rest):
                    server = rest[i + 1]
                elif tok in ("-t", "--token") and i + 1 < len(rest):
                    token = rest[i + 1]
            return server, token

        try:
            if sub == "health":
                result = await asyncio.to_thread(ish.health)
                # f6 (T47): the org's pinned OOB server / SSRF URL (never the token).
                from app.services.agent.integration_settings import agent_oob_context

                result = {**result, **await asyncio.to_thread(agent_oob_context)}
            elif sub == "register":
                server, token = _server_token(parts[1:])
                result = await asyncio.to_thread(ish.register, server, token)
            elif sub in ("ensure", "session"):
                server, token = _server_token(parts[1:])
                result = await asyncio.to_thread(ish.ensure_session, server, token)
            elif sub == "poll":
                if len(parts) < 2:
                    return {"success": False, "output": "", "error": "poll requires a session_id", "exit_code": -1}
                result = await asyncio.to_thread(ish.poll, parts[1])
            elif sub == "list":
                result = await asyncio.to_thread(ish.list_sessions)
            elif sub == "stop":
                if len(parts) < 2:
                    return {"success": False, "output": "", "error": "stop requires a session_id", "exit_code": -1}
                result = await asyncio.to_thread(ish.stop, parts[1])
            else:
                return {
                    "success": False, "output": "",
                    "error": f"Unknown subcommand '{sub}'. Use health|register|ensure|poll|list|stop.",
                    "exit_code": -1,
                }
        except Exception as e:  # noqa: BLE001
            logger.exception("interactsh %s failed", sub)
            return {"success": False, "output": "", "error": str(e), "exit_code": -1}

        out = json.dumps(result, indent=2, default=str)
        return {
            "success": bool(result.get("success", False)),
            "output": out,
            "error": result.get("error") if not result.get("success") else None,
            "exit_code": 0 if result.get("success") else -1,
        }

    async def _execute_semgrep(self, args: str) -> Dict[str, Any]:
        """Run Semgrep SAST. Exit code 1 means findings were found (treat as success)."""
        parts = self._parse_args(args)
        if not parts:
            return {
                "success": False, "output": "",
                "error": (
                    "execute_semgrep requires args (e.g. '--config auto /path/to/src --json')"
                ),
                "exit_code": -1,
            }
        # Inject --json if the agent forgot it and didn't ask for another format.
        has_format = any(
            p in ("--json", "--sarif", "--emacs", "--vim", "--gitlab-sast", "--junit-xml")
            or p.startswith("--json=")
            for p in parts
        )
        if not has_format:
            parts = ["--json"] + parts
        # Quiet progress noise so output stays findings-focused.
        if "--quiet" not in parts and "-q" not in parts:
            parts = ["--quiet"] + parts
        cmd = ["semgrep"] + parts
        result = await self._run_command(
            cmd, timeout=900, success_exit_codes={0, 1},
        )
        from app.services.mcp.cli_results import normalize_cli_result
        return normalize_cli_result("execute_semgrep", result)

    async def _semgrep_help(self) -> Dict[str, Any]:
        return await self._run_command(["semgrep", "--help"], timeout=MCP_HELP_TIMEOUT)

    async def _execute_trivy(self, args: str) -> Dict[str, Any]:
        """Run Trivy. Exit code 1 means vulnerabilities found (treat as success)."""
        parts = self._parse_args(args)
        if not parts:
            return {
                "success": False, "output": "",
                "error": (
                    "execute_trivy requires a subcommand "
                    "(e.g. 'fs /path --format json' or 'image nginx:latest --format json')"
                ),
                "exit_code": -1,
            }
        # Prefer JSON unless the agent already chose a format.
        has_format = any(
            p in ("--format", "-f") or p.startswith("--format=") or p.startswith("-f=")
            for p in parts
        )
        if not has_format:
            parts = parts[:1] + ["--format", "json"] + parts[1:]
        # Non-interactive / skip version check noise in agent loops.
        if "--quiet" not in parts and "-q" not in parts:
            parts = ["--quiet"] + parts
        cmd = ["trivy"] + parts
        result = await self._run_command(
            cmd, timeout=900, success_exit_codes={0, 1},
        )
        from app.services.mcp.cli_results import normalize_cli_result
        return normalize_cli_result("execute_trivy", result)

    async def _trivy_help(self) -> Dict[str, Any]:
        return await self._run_command(["trivy", "--help"], timeout=MCP_HELP_TIMEOUT)
    
    # ------------------------------------------------------------------
    # Aegis chokepoint: Censor → Lictor pre → handler → Lictor post → Augur
    # ------------------------------------------------------------------

    # Map MCP tool name → primary CLI binary, used so Lictor can build a
    # synthetic command vector for SSRF / destructive-flag / safe-default checks.
    # Tools without an entry use tool_name itself; for in-process tools the
    # checks still run against the args string.
    _HANDLER_BINARY: Dict[str, str] = {
        "execute_nuclei": "nuclei", "execute_naabu": "naabu",
        "execute_httpx": "pd-httpx", "execute_subfinder": "subfinder",
        "execute_subfaster": "subfaster",
        "execute_dnsx": "dnsx", "execute_katana": "katana",
        "execute_curl": "curl", "execute_nmap": "nmap",
        "execute_masscan": "masscan", "execute_ffuf": "ffuf",
        "execute_amass": "amass", "execute_whatweb": "whatweb",
        "execute_knockpy": "knockpy", "execute_gau": "gau",
        "execute_kiterunner": "kr", "execute_arjun": "arjun",
        "execute_xsstrike": "xsstrike", "execute_sqlmap": "sqlmap",
        "execute_dalfox": "dalfox", "execute_commix": "commix",
        "execute_hydra": "hydra", "execute_feroxbuster": "feroxbuster",
        "execute_gitleaks": "gitleaks", "execute_cmseek": "cmseek",
        "execute_testssl": "testssl", "execute_sslyze": "sslyze",
        "execute_nikto": "nikto", "execute_wafw00f": "wafw00f",
        "execute_wpscan": "wpscan", "execute_schemathesis": "schemathesis",
        "execute_astf": "astf",
        "execute_tldfinder": "tldfinder", "execute_waybackurls": "waybackurls",
        "execute_hermes": "trufflehog", "execute_themis": "prowler",
        "execute_atlas": "pius", "execute_argus": "titus",
        "execute_jwt": "jwt_tool", "execute_interactsh": "interactsh-client",
        "execute_semgrep": "semgrep", "execute_trivy": "trivy",
    }

    @staticmethod
    def _diff_tokens(original: List[str], modified: List[str]) -> List[str]:
        """Return tokens added by Lictor's modified_command (suffix-diff)."""
        if len(modified) <= len(original):
            return []
        return modified[len(original):]

    def tool_binary_available(self, name: str) -> bool:
        """True if the external binary a tool needs is installed on this worker.

        Tools that don't shell out to an external binary (DB queries, pure-Python
        HTTP probes) are always available. Results are cached because installed
        binaries don't appear/disappear at runtime.
        """
        cache = getattr(self, "_tool_availability_cache", None)
        if cache is None:
            cache = {}
            self._tool_availability_cache = cache
        if name in cache:
            return cache[name]

        import shutil
        import os

        if name == "execute_httpx":
            bin_ = self._projectdiscovery_httpx_bin()
            ok = bool(shutil.which(bin_)) or (
                os.path.isfile(bin_) and os.access(bin_, os.X_OK)
            )
        elif name == "execute_interactsh":
            from app.services import interactsh_service

            ok = interactsh_service._binary() is not None
        elif name in self._HANDLER_BINARY:
            ok = bool(shutil.which(self._HANDLER_BINARY[name]))
        else:
            # Not a CLI-binary tool (browser tools have their own fallbacks;
            # everything else is in-process) — treat as available.
            ok = True

        cache[name] = ok
        return ok

    def unavailable_tools(self) -> List[str]:
        """execute_* CLI tools whose binary is missing on this worker.

        Used to steer the agent away from tools that can only return
        "Command not found", and to fail those calls fast at the chokepoint.
        """
        names = set(self._HANDLER_BINARY.keys()) | {"execute_httpx"}
        return sorted(n for n in names if not self.tool_binary_available(n))

    async def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """
        Aegis chokepoint for every tool invocation.

        Order of operations:
          1. Resolve tool + required-parameter check (existing behavior).
          2. Censor validates argument shape (rejects malformed inputs early
             with structured, agent-friendly error messages).
          3. Lictor pre-hooks run against a synthetic command vector
             (block_ssrf_targets, block_destructive_flags, inject_safe_defaults,
              enforce_org_scope, rate_limit). Hooks may rewrite the args.
          4. Handler executes (with possibly rewritten args).
          5. Lictor post-hooks run (audit_log, clip_output).
          6. Augur interprets the output (smart per-tool filter; appends
             next-step pivots like wpscan-on-WordPress, ffuf-on-/admin,
             curl-on-/.git so the agent can chain deterministically).
        """
        tool = self.registry.get(name)
        if not tool:
            return {"success": False, "error": f"Tool '{name}' not found"}
        if not tool.handler:
            return {"success": False, "error": f"Tool '{name}' has no handler"}

        # Fail fast on CLI tools whose binary isn't installed on this worker, so
        # the agent gets one clear, non-retryable signal instead of paying the
        # subprocess-spawn cost only to read a generic "Command not found".
        if (name in self._HANDLER_BINARY or name == "execute_httpx") and not self.tool_binary_available(name):
            return {
                "success": False,
                "output": "",
                "error": (
                    f"{name} is not installed on this worker. Do not retry it — "
                    "pick a different available tool to keep making progress."
                ),
                "exit_code": -1,
                "tool_unavailable": True,
            }

        # 1. Required-parameter check
        for param in tool.required_params:
            if param not in arguments:
                return {
                    "success": False,
                    "error": f"Missing required parameter: {param}",
                }

        # 2. Censor — input validation
        if getattr(settings, "AGENT_CENSOR_ENABLED", True):
            verdict = get_censor().validate(name, arguments)
            if not verdict.ok:
                logger.info("censor rejected %s: %s", name, verdict.error)
                return {
                    "success": False,
                    "output": "",
                    "error": verdict.error,
                    "exit_code": -1,
                    "censor_blocked": True,
                }
            arguments = verdict.normalized

        # 3. Lictor pre-hooks
        lictor = get_lictor()
        user_id, org_id, session_id = _current_tenant_context()
        raw_args = arguments.get("args", "") if isinstance(arguments.get("args"), str) else ""
        try:
            parsed = self._parse_args(raw_args) if raw_args else []
        except Exception:
            parsed = []
        binary = self._HANDLER_BINARY.get(name, name.replace("execute_", ""))
        pre_command = [binary] + parsed

        if getattr(settings, "AGENT_LICTOR_ENABLED", True):
            # m3: the scope hook checks on the loop from a cache; load it first.
            from app.services import target_scope as _target_scope

            await _target_scope.ensure_loaded(org_id)
            pre_ctx = LictorHookContext(
                tool_name=name,
                args=raw_args,
                parsed_args=parsed,
                command=pre_command,
                org_id=org_id,
                user_id=user_id,
                session_id=session_id,
            )
            pre_result = lictor.run_pre(pre_ctx)
            if not pre_result.allowed:
                return {
                    "success": False,
                    "output": "",
                    "error": pre_result.reason or "Lictor blocked execution",
                    "exit_code": -1,
                    "lictor_blocked": True,
                }
            # If Lictor injected/changed tokens, rewrite arguments["args"] so
            # the handler's own command construction picks them up.
            if pre_result.modified_command and pre_result.modified_command != pre_command:
                added = self._diff_tokens(pre_command, pre_result.modified_command)
                if added:
                    addendum = " ".join(shlex.quote(t) for t in added)
                    arguments["args"] = (raw_args + " " + addendum).strip()
                    pre_command = pre_result.modified_command
            lictor_metadata = pre_result.metadata
        else:
            lictor_metadata = {}

        # 4. Handler
        start = time.monotonic()
        try:
            # r2: network CLIs this call launches go through a pinning proxy
            # held to the run's scope; closed when the call returns.
            with await _cli_egress_job(name, org_id):
                result = await tool.handler(**arguments)
        except Exception as e:
            logger.error("Tool execution error %s: %s", name, e)
            result = {"success": False, "output": "", "error": str(e), "exit_code": -1}
        duration_ms = (time.monotonic() - start) * 1000.0
        if not isinstance(result, dict):
            result = {"success": True, "output": str(result), "error": None, "exit_code": 0}

        # 5. Lictor post-hooks
        if getattr(settings, "AGENT_LICTOR_ENABLED", True):
            post_ctx = LictorPostHookContext(
                tool_name=name,
                args=arguments.get("args", "") if isinstance(arguments.get("args"), str) else "",
                command=pre_command,
                result=result,
                duration_ms=duration_ms,
                org_id=org_id,
                user_id=user_id,
                session_id=session_id,
                metadata=lictor_metadata,
            )
            post_result = lictor.run_post(post_ctx)
            if post_result.modified_result is not None:
                result = post_result.modified_result

        # 6. Augur — smart output interpretation + next-step pivots
        # Incomplete scanner output is a lead for review, not a completed
        # scan result for Augur to summarize or promote into next steps.
        if (getattr(settings, "AGENT_AUGUR_ENABLED", True)
                and result.get("output") and not result.get("timed_out")):
            max_chars = getattr(settings, "AGENT_TOOL_OUTPUT_MAX_CHARS", 20000)
            reading = get_augur().interpret(name, result["output"], max_chars=max_chars)
            if reading is not None:
                augur_block = {
                    "kept": reading.kept,
                    "dropped": reading.dropped,
                    "actionable_signals": reading.actionable_signals,
                    "next_steps": [ns.to_dict() for ns in reading.next_steps],
                    "raw_truncated": reading.raw_truncated,
                }
                if getattr(settings, "AGENT_AUGUR_VERBOSE", False):
                    result["raw_output"] = result["output"]
                result["output"] = reading.to_text()
                result["augur"] = augur_block

        # Last-chance: scanners that use non-zero exit to mean "found issues"
        # (WPScan=5, Semgrep/Trivy=1) must never look like failures to the agent.
        from app.services.mcp.cli_results import normalize_cli_result
        result = normalize_cli_result(name, result)

        return result
    
    def get_tools(self) -> List[Dict[str, Any]]:
        """Get list of available tools."""
        return self.registry.list_tools()
    
    def get_tools_for_phase(self, phase: str) -> List[Dict[str, Any]]:
        """Get tools available in a phase."""
        return self.registry.get_tools_for_phase(phase)


# Global server instance
_mcp_server: Optional[MCPServer] = None


def get_mcp_server() -> MCPServer:
    """Get or create the global MCP server."""
    global _mcp_server
    if _mcp_server is None:
        _mcp_server = MCPServer()
    return _mcp_server
