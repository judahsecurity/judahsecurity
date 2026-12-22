"""Graph sync must bound ORM objects held while processing large inventories."""

from contextlib import contextmanager
from types import SimpleNamespace

from app.services import graph_service
from app.services.graph_sync_scope import graph_asset_values_for_hosts


def test_graph_sync_processes_bounded_pages(monkeypatch):
    class FakeQuery:
        def __init__(self, db):
            self.db = db
            self.page_size = None

        def options(self, *args):
            return self

        def filter(self, *criteria):
            for criterion in criteria:
                if getattr(criterion.left, "key", None) == "id":
                    self.db.last_ids.append(criterion.right.value)
            return self

        def order_by(self, *args):
            return self

        def limit(self, size):
            self.page_size = size
            return self

        def all(self):
            self.db.page_sizes.append(self.page_size)
            batch = self.db.assets[self.db.cursor:self.db.cursor + self.page_size]
            self.db.cursor += len(batch)
            return batch

    class FakeDb:
        def __init__(self):
            self.assets = [SimpleNamespace(id=i) for i in range(1, 406)]
            self.cursor = 0
            self.page_sizes = []
            self.last_ids = []
            self.expunge_count = 0
            self.closed = False

        def query(self, model):
            return FakeQuery(self)

        def expunge_all(self):
            self.expunge_count += 1

        def close(self):
            self.closed = True

    db = FakeDb()
    monkeypatch.setattr(graph_service, "SessionLocal", lambda: db)
    graph = graph_service.GraphService()
    graph._connected = True
    synced = []
    same_ip_syncs = []
    graph._sync_asset = lambda session, asset, org_id: synced.append(asset.id)
    graph._create_same_ip_links = lambda session, org_id: same_ip_syncs.append(org_id)

    connectivity_instances = []

    class RecordingConnectivity:
        def __init__(self, session, org_id):
            self.pages = []
            self.finished = None
            connectivity_instances.append(self)

        def add_assets(self, assets):
            self.pages.append([asset.id for asset in assets])

        def finish(self, wiz_endpoints=(), path_steps=(), full=False, runtime_edges=()):
            self.finished = {"full": full}
            self.runtime_edges = list(runtime_edges)

    monkeypatch.setattr(graph_service, "ConnectivitySync", RecordingConnectivity)
    monkeypatch.setattr(graph_service, "load_wiz_endpoints", lambda db, org_id: [])
    monkeypatch.setattr(graph_service, "load_exposure_path_steps", lambda db, org_id: [])
    runtime_edge = {"from_asset_id": 1, "to_asset_id": 2, "port": 5432}
    monkeypatch.setattr(graph_service, "load_runtime_edges", lambda db, org_id: [runtime_edge])
    link_pages = []
    monkeypatch.setattr(graph_service, "sync_app_nodes", lambda session, db, org_id: 0)
    monkeypatch.setattr(graph_service, "sync_asset_links",
                        lambda session, org_id, assets: link_pages.append([a.id for a in assets]))

    @contextmanager
    def fake_session():
        yield object()

    graph.session = fake_session
    assert graph.sync_organization(7) == {"synced": 405, "error": None}
    assert synced == list(range(1, 406))
    # Reachability is written page by page (not from the last, empty page)
    # and pruned once, after every page.
    [connectivity] = connectivity_instances
    assert [len(page) for page in connectivity.pages] == [200, 200, 5]
    assert [asset_id for page in connectivity.pages for asset_id in page] == list(range(1, 406))
    assert connectivity.finished == {"full": True}
    assert connectivity.runtime_edges == [runtime_edge]
    assert [len(page) for page in link_pages] == [200, 200, 5]
    assert db.page_sizes == [200, 200, 200, 200]
    assert db.last_ids == [0, 200, 400, 405]
    assert db.expunge_count == 3
    assert db.closed
    assert same_ip_syncs == [7]


def test_graph_sync_scope_normalizes_hosts():
    assert graph_asset_values_for_hosts([
        "HTTPS://EXAMPLE.COM:443/path", "example.com", "10.0.0.1:8443",
        "2001:db8::1", "[2001:db8::1]:443", "", None,
    ]) == [
        "10.0.0.1", "2001:db8::1", "HTTPS://EXAMPLE.COM:443/path", "example.com",
    ]
