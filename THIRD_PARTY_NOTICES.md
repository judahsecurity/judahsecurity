# Third party notices

`backend/app/services/emerging_checks/oracle_xdb_probe.py` is adapted from
[Ostorlab agent_asteroid](https://github.com/Ostorlab/agent_asteroid/blob/main/agent/common/oracle_xdb_probe.py),
licensed under Apache License 2.0. The license text is in
`backend/app/services/emerging_checks/LICENSE-APACHE-2.0.txt`.

`backend/tests/test_oracle_xdb_wire.py` adapts the same project's loopback
protocol tests under that license.

Changes: imported into the Judah Security service package; restricted TNS
redirects to the selected host.
