"""q1: curl request-body values are not read as targets.

Before q1 ``execute_curl -d 'https://cb.x/' https://t/`` named cb.x as a
destination (over-refusal: a callback URL in a body is not where the request
goes). --json, -F, --data-urlencode and -u had the same problem.
"""

import pytest

from app.services.agent.tool_target_scope import extract_cli_targets


@pytest.mark.parametrize("args", [
    "-d 'https://cb.example/' https://t.example/",
    "--data-urlencode url=https://cb.example/ https://t.example/",
    "--json '{\"u\": \"https://cb.example/\"}' https://t.example/",
    "-F 'callback=https://cb.example/' https://t.example/",
    "--form-string 'x=https://cb.example/' https://t.example/",
    "--data-ascii https://cb.example/ https://t.example/",
    "-u admin:secret https://t.example/",
    "-X POST -d https://cb.example/ -- https://t.example/",
])
def test_body_values_are_not_targets(args):
    assert extract_cli_targets("execute_curl", args) == ["t.example"]


def test_destinations_are_still_read():
    assert extract_cli_targets("execute_curl", "-x http://proxy.example:8080 https://t.example/") == [
        "proxy.example", "t.example"]
    assert "1.2.3.4" in extract_cli_targets("execute_curl",
                                            "--resolve t.example:443:1.2.3.4 https://t.example/")
    assert extract_cli_targets("execute_curl", "--url https://t.example/") == ["t.example"]
