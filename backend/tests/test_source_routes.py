"""Route inventory from source with an auth hint; unguarded routes become hypotheses."""

from app.services.agent import source_leads
from app.services.agent.engagement_brain import EngagementBrain


def _repo(tmp_path):
    files = {
        "api/app.py": (
            "from fastapi import Depends\n"
            "@router.get('/users/{user_id}', dependencies=[Depends(get_current_user)])\n"
            "def read_user(user_id): ...\n\n"
            "@router.post('/coupons/{code}/redeem')\n"
            "def redeem(code): ...\n"
            "@app.route('/legacy', methods=['POST'])\n"
            "def legacy(): ...\n"),
        "web/server.js": (
            "app.get('/health', (req, res) => res.send('ok'))\n"
            "router.delete('/api/items/:id', requireAuth, handler)\n"),
        "src/main/java/Ctl.java": (
            "@PreAuthorize(\"hasRole('ADMIN')\")\n"
            "@GetMapping(\"/admin/report\")\n"
            "public String report() { return \"\"; }\n"),
        "routes/web.php": "Route::post('/upload', [UploadController::class, 'store']);\n",
        "pages/api/orders/[id].ts": "export default function handler(req, res) {}\n",
        "app/api/export/route.ts": "export async function GET(req) {}\n",
        "node_modules/lib/x.js": "app.get('/ignored', h)\n",
        "tests/test_x.py": "@app.get('/test-only')\n",
    }
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(tmp_path)


def test_extract_routes_across_frameworks(tmp_path):
    routes = source_leads.extract_routes(_repo(tmp_path))
    found = {(r["method"], r["path"]): r for r in routes}
    assert found[("GET", "/users/{user_id}")]["auth"] == "auth"
    assert found[("POST", "/coupons/{code}/redeem")]["auth"] == "unknown"
    assert found[("POST", "/coupons/{code}/redeem")]["params"] == ["code"]
    assert ("POST", "/legacy") in found
    assert found[("DELETE", "/api/items/:id")]["auth"] == "auth"
    assert found[("GET", "/admin/report")]["auth"] == "auth"
    assert ("POST", "/upload") in found
    assert ("ANY", "/api/orders/[id]") in found
    assert ("GET", "/api/export") in found
    assert not any(r["path"] in ("/ignored", "/test-only") for r in routes)


def test_unguarded_parameterised_routes_rank_first_and_become_hypotheses(tmp_path):
    routes = source_leads.extract_routes(_repo(tmp_path))
    ranked = source_leads.rank_routes(routes)
    assert ranked[0]["auth"] != "auth"
    brain = EngagementBrain(target="https://shop.test")
    added = source_leads.ingest_route_hypotheses(brain, ranked, base_url="https://shop.test")
    titles = [h.title for h in added]
    assert any("POST /coupons/{code}/redeem" in t for t in titles)
    assert not any("/users/{user_id}" in t for t in titles)        # guarded
    assert not any("/health" in t for t in titles)                # no params, read-only
    redeem = next(h for h in added if "/coupons" in h.title)
    assert redeem.target == "https://shop.test/coupons/1/redeem" and redeem.specialist == "api_authz"
    assert source_leads.ingest_route_hypotheses(brain, ranked, base_url="https://shop.test") == []
