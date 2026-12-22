"""NetBrain evidence projected into a real Neo4j 5 database.

Skipped unless NEO4J_TEST_URI is set. Wipes the database it connects to.
"""

import os

import pytest

from app.models.asset import AssetType
from test_graph_connectivity_neo4j import ORG, OTHER_ORG, graph, make_asset, make_vuln, sync  # noqa: F401

pytestmark = pytest.mark.skipif(not os.getenv("NEO4J_TEST_URI"), reason="NEO4J_TEST_URI not set")


def netbrain(verdict="prerequisite_absent", device_id="dev-1", hostname="edge-rtr-1", mgmt_ip="10.20.0.1", **extra):
    assessment = {
        "source": "netbrain", "integration_id": 7, "verdict": verdict,
        "reason": "cisco_documented_configuration_prerequisite",
        "configuration_time": "2026-12-17T08:00:00+00:00", "configuration_age_hours": 3.5,
        "configuration_sha256": "a" * 64, "exploitable_transports": [] if verdict != "prerequisite_present" else ["https"],
        "relevant_configuration": ["no ip http server"], "analysis": "prerequisite absent",
        "device_id": device_id, "device_hostname": hostname, "device_management_ip": mgmt_ip,
        "asset_match_basis": "exact_management_ip_or_hostname", "managed_status": True,
        "evaluated_at": "2026-12-17T11:30:00+00:00", "status_action": "mitigated",
    }
    assessment.update(extra)
    return {"netbrain_exposure": assessment}


def router(asset_id=70, org=ORG, vuln_id=701, meta=None):
    vuln = make_vuln(vuln_id, cve="CVE-2023-20198")
    vuln.metadata_ = meta if meta is not None else netbrain()
    return make_asset(asset_id, org=org, asset_type=AssetType.IP_ADDRESS, value="10.20.0.1",
                      ips=["10.20.0.1"], vulns=[vuln])


def evidence(graph, vuln_id):
    with graph.session() as session:
        return session.run("""
            MATCH (v:Vulnerability {vuln_id: $vid})-[e:PREREQUISITE_EVIDENCE]->(d:NetworkDevice)
            OPTIONAL MATCH (d)-[:MANAGED_AT]->(ip:IP)
            OPTIONAL MATCH (a:Asset)-[i:IDENTIFIED_AS]->(d)
            RETURN e.verdict AS verdict, e.evidence AS evidence, e.source AS source,
                   e.configuration_sha256 AS sha, e.exploitable_transports AS transports,
                   d.device_id AS device, d.hostname AS hostname, d.organization_id AS device_org,
                   ip.address AS mgmt_ip, ip.organization_id AS ip_org,
                   collect(a.asset_id) AS identified_assets, collect(i.basis) AS bases
        """, vid=vuln_id).data()


def test_verdict_links_finding_to_device_and_management_ip(graph):
    sync(graph, [router()])

    assert evidence(graph, 701) == [{
        "verdict": "prerequisite_absent", "evidence": "reported", "source": "netbrain", "sha": "a" * 64,
        "transports": [], "device": "dev-1", "hostname": "edge-rtr-1", "device_org": ORG,
        "mgmt_ip": "10.20.0.1", "ip_org": ORG, "identified_assets": [70],
        "bases": ["exact_management_ip_or_hostname"],
    }]


def test_new_verdict_replaces_old_one(graph):
    sync(graph, [router()])
    sync(graph, [router(meta=netbrain(verdict="prerequisite_present", status_action="reopened"))])

    rows = evidence(graph, 701)
    assert [(r["verdict"], r["transports"]) for r in rows] == [("prerequisite_present", ["https"])]


def test_assessment_without_a_device_removes_stale_links(graph):
    sync(graph, [router()])
    sync(graph, [router(meta=netbrain(verdict="unknown", device_id=None, hostname=None, mgmt_ip=None,
                                      reason="device_not_found"))])

    assert evidence(graph, 701) == []
    with graph.session() as session:
        links = session.run(
            "MATCH (:Asset {asset_id: 70})-[r:IDENTIFIED_AS]->() RETURN count(r) AS n"
        ).single()["n"]
    assert links == 0


def test_findings_without_netbrain_data_get_no_device(graph):
    sync(graph, [router(meta={})])

    with graph.session() as session:
        assert session.run("MATCH (d:NetworkDevice) RETURN count(d) AS n").single()["n"] == 0


def test_same_device_id_in_two_organizations_stays_separate(graph):
    sync(graph, [router()])
    sync(graph, [router(asset_id=71, org=OTHER_ORG, vuln_id=711,
                        meta=netbrain(verdict="prerequisite_present"))], org=OTHER_ORG)

    ours, theirs = evidence(graph, 701), evidence(graph, 711)
    assert (ours[0]["device_org"], ours[0]["ip_org"], ours[0]["verdict"]) == (ORG, ORG, "prerequisite_absent")
    assert (theirs[0]["device_org"], theirs[0]["ip_org"], theirs[0]["verdict"]) == (
        OTHER_ORG, OTHER_ORG, "prerequisite_present")
    assert ours[0]["identified_assets"] == [70] and theirs[0]["identified_assets"] == [71]


def test_agent_finding_lookup_shows_network_prerequisite(graph):
    sync(graph, [router()])

    rows = graph.lookup_for_agent(ORG, "finding", "vuln 701")

    assert rows[0]["finding_id"] == 701
    assert rows[0]["prerequisites"] == [{
        "source": "netbrain", "device": "edge-rtr-1", "verdict": "prerequisite_absent",
        "evidence": "reported", "configuration_time": "2026-12-17T08:00:00+00:00",
    }]
