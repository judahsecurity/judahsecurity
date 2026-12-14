"""Asset query language (P53): parser, compiler, limits, injection and tenancy."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.asset import Asset, AssetStatus, AssetType
from app.services import asset_dsl
from app.services.asset_dsl import DSLError, Group, Term, parse, tokenize


# --------------------------------------------------------------------- parser


def test_tokenize_operators_and_quotes():
    kinds = [(t.kind, t.value) for t in tokenize('a==1 && (b!="x y" || c>=2) d<=3 e>4 f<5')]
    assert ("OP", "==") in kinds and ("OP", "!=") in kinds and ("OP", ">=") in kinds
    assert ("OP", "<=") in kinds and ("OP", ">") in kinds and ("OP", "<") in kinds
    assert ("STRING", "x y") in kinds and ("AND", "&&") in kinds and ("OR", "||") in kinds
    assert kinds[-1] == ("EOF", "")


def test_quoted_string_escapes():
    tok = tokenize(r'"a \"b\" \\ c\n\t" ' + r"'it\'s'")
    assert tok[0].value == 'a "b" \\ c\n\t'
    assert tok[1].value == "it's"


def test_precedence_and_binds_tighter_than_or():
    tree = parse("tech=nginx || port=443 && title=login")
    assert isinstance(tree, Group) and tree.kind == "or"
    assert isinstance(tree.children[0], Term) and tree.children[0].field == "technology"
    assert tree.children[1].kind == "and"


def test_parentheses_and_keywords_and_juxtaposition():
    tree = parse("(tech=nginx OR tech=apache) and port>=8000 admin")
    assert tree.kind == "and" and len(tree.children) == 3
    assert tree.children[0].kind == "or"
    bare = tree.children[2]
    assert bare.field == "" and bare.value == "admin"


def test_aliases_are_resolved():
    tree = parse("technologies==nginx && label=prod && http_status=200")
    assert [c.field for c in tree.children] == ["technology", "tag", "status_code"]


@pytest.mark.parametrize("query, message, position", [
    ("", "empty query", 0),
    ("tech=", "expected a value", 5),
    ("=nginx", "expected a field", 0),
    ("(tech=nginx", "missing ')'", 0),
    ("tech=nginx)", "unmatched ')'", 10),
    ("tech=nginx &&", "unexpected end", 13),
    ("&& tech=x", "expected a term", 0),
    ('title="abc', "unterminated", 6),
    (r'title="a\q"', "unknown escape", 8),
    ("nosuch=1", "unknown field 'nosuch'", 0),
    ("title>3", "does not support '>'", 0),
    ("port=abc", "whole number", 0),
    ("live=maybe", "true or false", 0),
    ("tech=a & b", "use '&&'", 7),
    ("tech!nginx", "must be followed by '='", 4),
    ("()", "empty parentheses", 1),
    ('"title"=x', "cannot be quoted", 0),
])
def test_errors_carry_positions(query, message, position):
    with pytest.raises(DSLError) as info:
        parse(query)
    assert message in info.value.message
    assert info.value.position == position
    assert info.value.to_detail()["position"] == position


def test_limits_length_depth_terms():
    with pytest.raises(DSLError, match="longer than"):
        parse("a" * (asset_dsl.MAX_LENGTH + 1))
    deep = "(" * (asset_dsl.MAX_DEPTH + 1) + "x" + ")" * (asset_dsl.MAX_DEPTH + 1)
    with pytest.raises(DSLError, match="nested deeper") as info:
        parse(deep)
    assert info.value.position == asset_dsl.MAX_DEPTH
    ok = "(" * asset_dsl.MAX_DEPTH + "x" + ")" * asset_dsl.MAX_DEPTH
    parse(ok)
    many = " || ".join(f"tag=t{i}" for i in range(asset_dsl.MAX_TERMS + 1))
    with pytest.raises(DSLError, match="more than"):
        parse(many)
    parse(" || ".join(f"tag=t{i}" for i in range(asset_dsl.MAX_TERMS)))
    with pytest.raises(DSLError, match="value longer"):
        parse("title=" + "x" * (asset_dsl.MAX_VALUE_LENGTH + 1))
    with pytest.raises(DSLError, match="out of range"):
        parse("port=99999999999")


# ------------------------------------------------------------------ injection


@pytest.mark.parametrize("payload", [
    "' OR 1=1 --",
    "x'; DROP TABLE assets; --",
    '") OR ("1"="1',
    "%",
    "_",
    "\\",
    "1 UNION SELECT password FROM users",
])
def test_values_are_bound_parameters_never_sql(payload):
    quoted = '"' + payload.replace("\\", "\\\\").replace('"', '\\"') + '"'
    expr = asset_dsl.compile_filter(f"title={quoted} || tech=={quoted} || tag!={quoted}")
    compiled = expr.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert "DROP" not in sql and "UNION" not in sql and "1=1" not in sql
    assert any(payload in str(v) or payload.lower() in str(v) for v in compiled.params.values())


def test_like_wildcards_are_escaped():
    expr = asset_dsl.compile_filter('title="50%_off"')
    params = expr.compile(dialect=postgresql.dialect()).params
    assert "%50\\%\\_off%" in params.values()


def test_field_names_cannot_reach_arbitrary_columns():
    for name in ("organization_id", "metadata", "password", "id", "__class__"):
        with pytest.raises(DSLError, match="unknown field"):
            parse(f"{name}=1")


# --------------------------------------------------------------- end to end


@pytest.fixture
def db():
    from app.models.label import Label, asset_labels
    from app.models.organization import Organization
    from app.models.port_service import PortService, PortState
    from app.models.technology import Technology, asset_technologies

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for table in (Organization.__table__, Asset.__table__, PortService.__table__,
                  Technology.__table__, asset_technologies, Label.__table__, asset_labels):
        table.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:
        s.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
        nginx = Technology(id=1, name="Nginx", slug="nginx")
        wp = Technology(id=2, name="WordPress", slug="wordpress")
        s.add_all([nginx, wp])
        a = Asset(id=1, organization_id=1, asset_type=AssetType.SUBDOMAIN, value="app.acme.test",
                  name="app.acme.test", http_title="Login portal", http_status=200, risk_score=80,
                  tags=["prod", "web"], ip_address="198.51.100.7",
                  ip_addresses=["198.51.100.7", "198.51.100.8"], is_live=True,
                  status=AssetStatus.VERIFIED)
        b = Asset(id=2, organization_id=1, asset_type=AssetType.DOMAIN, value="acme.test",
                  name="acme.test", http_title=None, http_status=404, risk_score=10, tags=["staging"],
                  is_live=False, status=AssetStatus.DISCOVERED)
        c = Asset(id=3, organization_id=2, asset_type=AssetType.SUBDOMAIN, value="app.other.test",
                  name="app.other.test", http_title="Login", http_status=200, risk_score=90,
                  tags=["prod"], is_live=True)
        s.add_all([a, b, c])
        a.technologies.append(nginx)
        b.technologies.append(wp)
        c.technologies.append(nginx)
        s.add_all([
            PortService(asset_id=1, port=443, state=PortState.OPEN, service_name="https",
                        service_product="nginx"),
            PortService(asset_id=1, port=8443, state=PortState.OPEN, service_name="https"),
            PortService(asset_id=2, port=22, state=PortState.CLOSED, service_name="ssh"),
            PortService(asset_id=3, port=443, state=PortState.OPEN),
        ])
        s.add(Label(id=1, name="crown-jewel", organization_id=1))
        s.flush()
        s.execute(asset_labels.insert().values(asset_id=2, label_id=1))
        s.commit()
    return factory


def _ids(factory, query, org=1):
    with factory() as s:
        rows = (s.query(Asset).filter(Asset.organization_id == org)
                .filter(asset_dsl.compile_filter(query)).all())
        return sorted(r.id for r in rows)


@pytest.mark.parametrize("query, expected", [
    ("tech=nginx", [1]),
    ("tech==wordpress", [2]),
    ("tech==word", []),
    ("tech!=nginx", [2]),
    ("port=443", [1]),
    ("port>=8000", [1]),
    ("port=22", []),            # closed ports do not count
    ("port!=443", [2]),
    ("title=login", [1]),
    ("title!=login", [2]),      # an empty title does not contain it
    ("status_code>=400", [2]),
    ("status_code!=200", [2]),
    ("risk>50 && live=true", [1]),
    ("tag==prod", [1]),
    ("tag=pro", [1]),
    ("tag==crown-jewel", [2]),  # labels count as tags
    ("tag!=prod", [2]),
    ("ip==198.51.100.8", [1]),
    ("ip=198.51.100", [1]),
    ("type==domain", [2]),
    ("type=subdomain", [1]),
    ("status==verified", [1]),
    ("service=nginx", [1]),
    ("host==acme.test", [2]),
    ("(tech=nginx || tech=wordpress) && port!=443", [2]),
    ("app", [1]),
    ("live=false || risk<=10", [2]),
])
def test_queries_against_rows(db, query, expected):
    assert _ids(db, query) == expected


def test_tenant_scoping_is_kept_under_or(db):
    # An OR at the top cannot reach another organization's rows: the caller's
    # tenant filter wraps the whole compiled expression.
    assert _ids(db, "tech=nginx || port=443 || title=login") == [1]
    assert _ids(db, "tech=nginx", org=2) == [3]


# ------------------------------------------------------------------ the route


@pytest.fixture
def client(db, monkeypatch):
    from app.api.deps import get_current_active_user, get_db
    from app.api.routes import assets as assets_routes

    monkeypatch.setattr(assets_routes, "_batch_vuln_counts", lambda _db, _ids: {})
    monkeypatch.setattr(assets_routes, "batch_ip_relationships", lambda _db, _rows: {})
    app = FastAPI()
    app.include_router(assets_routes.router)
    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False)

    def get_session():
        s = db()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = get_session
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app), user


def test_route_ands_dsl_with_existing_filters(client):
    http, _ = client
    body = http.get("/assets/", params={"dsl": "tech=nginx || tech=wordpress"}).json()
    assert sorted(i["id"] for i in body["items"]) == [1, 2] and body["total"] == 2
    body = http.get("/assets/", params={"dsl": "tech=nginx || tech=wordpress",
                                        "is_live": True}).json()
    assert [i["id"] for i in body["items"]] == [1] and body["total"] == 1


def test_route_scopes_to_the_users_organization(client):
    http, _ = client
    body = http.get("/assets/", params={"dsl": "title=login"}).json()
    assert [i["id"] for i in body["items"]] == [1]
    # organization_id is ignored for a non-superuser
    body = http.get("/assets/", params={"dsl": "title=login", "organization_id": 2}).json()
    assert [i["id"] for i in body["items"]] == [1]


def test_route_returns_400_with_position(client):
    http, _ = client
    resp = http.get("/assets/", params={"dsl": "tech=nginx && (port>="})
    assert resp.status_code == 400
    detail = resp.json()["detail"]
    assert detail["error"] == "invalid_dsl" and detail["position"] == 21
    assert "expected a value" in detail["message"]


def test_saved_view_rejects_invalid_dsl():
    from fastapi import HTTPException

    from app.api.routes.asset_inventory import _check_filters

    _check_filters({"dsl": "tech=nginx && port>=8000"})
    with pytest.raises(HTTPException) as info:
        _check_filters({"dsl": "tech=("})
    assert info.value.status_code == 422 and "filters.dsl" in info.value.detail
    with pytest.raises(HTTPException):
        _check_filters({"dsl": 5})
