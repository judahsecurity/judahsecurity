"""Host stagnation: hosts whose recent runs found nothing go behind others."""
from app.services.agent.engagement_brain import EngagementBrain, Hypothesis
from app.services.agent.penetration_task_graph import (
    NODE_READY,
    ExecutorSummary,
    PenetrationTaskGraph,
    TaskNode,
    apply_executor_summary,
    claim_next,
    format_graph_for_scheduler,
    graph_from_dict,
    stagnant_hosts,
    summary_has_gain,
    sync_graph_from_brain,
)


def _brain():
    return EngagementBrain(target="https://app.example.com")


# --- host stagnation -----------------------------------------------------------

def test_stagnant_hosts_need_a_trailing_zero_gain_streak():
    graph = PenetrationTaskGraph(host_runs={
        "dead.example.com": [1] + [0] * 8,
        "alive.example.com": [0] * 7 + [1],
        "short.example.com": [0] * 5,
    })
    assert stagnant_hosts(graph, runs=8) == {"dead.example.com": 8}
    again = graph_from_dict(graph.to_dict())
    assert again.host_runs == graph.host_runs
    assert "stagnant hosts" in format_graph_for_scheduler(graph)


def test_claim_puts_stagnant_hosts_last_except_follow_through():
    graph = PenetrationTaskGraph(
        nodes={
            "a": TaskNode(id="a", title="a", specialist="xss", status=NODE_READY,
                          priority="critical", host="dead.example.com"),
            "b": TaskNode(id="b", title="b", specialist="sqli", status=NODE_READY,
                          priority="low", host="fresh.example.com"),
        },
        host_runs={"dead.example.com": [0] * 8},
    )
    assert claim_next(graph).hypothesis_id == "b"
    graph2 = PenetrationTaskGraph(
        nodes={
            "a": TaskNode(id="a", title="a", specialist="xss", status=NODE_READY,
                          priority="critical", host="dead.example.com", source="chain"),
            "b": TaskNode(id="b", title="b", specialist="sqli", status=NODE_READY,
                          priority="low", host="fresh.example.com"),
        },
        host_runs={"dead.example.com": [0] * 8},
    )
    assert claim_next(graph2).hypothesis_id == "a"


def test_apply_summary_logs_gain_per_host():
    brain = _brain()
    brain.hypotheses.append(Hypothesis(id="h1", title="t", assumption="a", test="t",
                                       pass_criteria="p", kill_criteria="k", specialist="xss",
                                       target="https://dead.example.com/x"))
    graph = sync_graph_from_brain(brain)
    node = graph.nodes["h1"]
    assert node.host == "dead.example.com"
    node.status, node.lease_id = "running", "L1"
    apply_executor_summary(graph, brain, ExecutorSummary(
        specialist="xss", lease_id="L1",
        hypothesis_results=[{"hypothesis_id": "h1", "verdict": "killed", "evidence_ids": ["e1"],
                             "evidence": "clean"}]))
    assert graph.host_runs["dead.example.com"] == [0]
    assert summary_has_gain(ExecutorSummary(specialist="x", leads=[{"url": "u"}]))
    assert not summary_has_gain(ExecutorSummary(
        specialist="x", facts=[{"summary": "clean", "negative": True, "confidence": "observed"}]))
