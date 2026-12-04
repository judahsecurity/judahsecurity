"""Database URL helpers shared by the API, workers and scripts."""


def sqlalchemy_database_url(url: str) -> str:
    """Pin the psycopg2 driver on a bare ``postgresql://`` URL.

    SQLAlchemy 2.1 maps ``postgresql://`` to psycopg (v3); the platform ships
    psycopg2. Writing the driver explicitly keeps every existing DATABASE_URL
    (compose files, .env, run_local.sh) working across SQLAlchemy upgrades.
    URLs that already name a driver are returned unchanged.
    """
    prefix = "postgresql://"
    if url.startswith(prefix):
        return "postgresql+psycopg2://" + url[len(prefix):]
    return url
