-- Application graph per host asset (backend/app/services/app_graph.py).
-- The backend also creates these tables at startup (Base.metadata.create_all);
-- this file is for databases managed by hand.

CREATE TABLE IF NOT EXISTS app_graph_nodes (
    id              SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id),
    asset_id        INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    node_key        VARCHAR(64)  NOT NULL,
    method          VARCHAR(16)  NOT NULL DEFAULT 'GET',
    shape           VARCHAR(512) NOT NULL DEFAULT '/',
    kind            VARCHAR(16)  NOT NULL DEFAULT 'page',
    parameters      JSON,
    statuses        JSON,
    tests           JSON,
    candidates      JSON,
    first_seen      TIMESTAMP NOT NULL DEFAULT now(),
    last_seen       TIMESTAMP NOT NULL DEFAULT now(),
    CONSTRAINT uq_app_graph_node UNIQUE (asset_id, node_key)
);
CREATE INDEX IF NOT EXISTS ix_app_graph_nodes_organization_id ON app_graph_nodes (organization_id);
CREATE INDEX IF NOT EXISTS ix_app_graph_nodes_asset_id ON app_graph_nodes (asset_id);
CREATE INDEX IF NOT EXISTS ix_app_graph_node_org_asset ON app_graph_nodes (organization_id, asset_id);

CREATE TABLE IF NOT EXISTS app_graph_edges (
    id              SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id),
    asset_id        INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    edge_key        VARCHAR(64)  NOT NULL,
    rel             VARCHAR(24)  NOT NULL,
    src_key         VARCHAR(64)  NOT NULL,
    dst_key         VARCHAR(64)  NOT NULL,
    src             VARCHAR(560) NOT NULL,
    dst             VARCHAR(560) NOT NULL,
    identity        VARCHAR(64)  NOT NULL DEFAULT '',
    detail          JSON,
    evidence_ids    JSON,
    seen            INTEGER NOT NULL DEFAULT 1,
    first_seen      TIMESTAMP NOT NULL DEFAULT now(),
    last_seen       TIMESTAMP NOT NULL DEFAULT now(),
    CONSTRAINT uq_app_graph_edge UNIQUE (asset_id, edge_key)
);
CREATE INDEX IF NOT EXISTS ix_app_graph_edges_organization_id ON app_graph_edges (organization_id);
CREATE INDEX IF NOT EXISTS ix_app_graph_edges_asset_id ON app_graph_edges (asset_id);
CREATE INDEX IF NOT EXISTS ix_app_graph_edge_org_asset ON app_graph_edges (organization_id, asset_id);
CREATE INDEX IF NOT EXISTS ix_app_graph_edge_src ON app_graph_edges (asset_id, src_key);
CREATE INDEX IF NOT EXISTS ix_app_graph_edge_dst ON app_graph_edges (asset_id, dst_key);
