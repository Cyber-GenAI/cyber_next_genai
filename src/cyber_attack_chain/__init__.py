"""
cyber_attack_chain - reconstruct attack chains from Elastic Security alerts and store them in
Elasticsearch and Neo4j, ready for graph analysis and graph neural networks.

``attack-chain --help`` lists the commands; the README describes the pipeline.
"""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cyber-attack-chain")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0+unknown"

__all__ = ["__version__"]
