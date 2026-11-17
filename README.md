Here is the English translation of the Persian quick-start section, formatted so you can paste it directly into `README.md`. If you replace the Persian section, remove the surrounding `<div dir="rtl">` and closing `</div>`.

---

## Quick Start Guide (English translation of the Persian section)

**What does this tool do?** It reads Elastic Security alerts in a time window, turns them into **attack chains** based on evidence (process lineage, lateral movement between hosts, and the weaker “same host, back-to-back” link), stores each chain in **Elasticsearch** (as a document) and in **Neo4j** (as a graph, in the style of the SEPSES vocabulary), and finally can export the chains for training a **graph neural network** (PyG/DGL).

**Honest warning:** all tests have been run only with fakes/simulators. This project has not yet been run against a real Elasticsearch and Neo4j. Before trusting the result, first look at `check` and `process --dry-run`.

1. **Prerequisite:** Python 3.10 or newer; for a ready-made Neo4j, Docker with Compose v2.

2. **Installation:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

3. **Configuration:** `cp .env.example .env` and `chmod 600 .env`; then in `.env` write the values for `ELASTIC_HOST`, the Elasticsearch login credentials, and `NEO4J_PASSWORD` (at least 8 characters, not `change-me`). If Elasticsearch is behind a reverse proxy at the `/elastic` path, leave `ELASTIC_PATH_PREFIX` as it is (the default); if it answers at the root, write `ELASTIC_PATH_PREFIX=/` (an empty value is ignored). A password containing the `$` character must be written in single quotes in `.env` (`NEO4J_PASSWORD='...'`); Docker Compose expands `$`, but the tool does not.

4. **Neo4j:** `scripts/installs_neo4j.sh` (with `--with-dashboard` to also start NeoDash) and then `scripts/setup_neo4j.sh` to create the constraints and indexes. If you have your own Neo4j, just write `NEO4J_URI`, `NEO4J_USER`, and `NEO4J_PASSWORD` in `.env` and run `attack-chain schema init`.

5. **Run:**

```bash
attack-chain check                                  # readiness of Elasticsearch and Neo4j
attack-chain process --dry-run --from now-24h       # without writing anything
attack-chain process --from now-24h                 # actual run
attack-chain list-chains                            # list chains
attack-chain show-attack-chain                      # show the newest chain
attack-chain export-graphs --out exports/chains.jsonl   # graph samples for training
```

6. **Exit codes:** `0` success, `1` failure or incomplete execution, `2` incorrect usage or incorrect configuration, `130` interrupted with Ctrl-C. With `--json`, machine-readable output goes to stdout and logs go to stderr.

**Important notes**

- TLS certificate verification is **on** by default; for an internal CA, set `ELASTIC_CA_CERTS` and do not turn verification off.
- `NEO4J_AUTH` only takes effect the first time and on an empty volume. To start over with a new password, run `docker compose down -v`; **this deletes the graph**.
- The `export-graphs` output file is **sensitive**: node IDs can contain host and user names. It contains no labels (for example, “this chain is APT29”), and they must be added from your own source.
- The daily index is named after the **day the chain started** (UTC); running over a long window creates many small indices (`TARGET_INDEX_ROLLOVER=none` gives a single index).
- A chain’s ID is derived from its oldest alert; if the chain later gains an older alert, it gets a new ID and the previous document/node remains.