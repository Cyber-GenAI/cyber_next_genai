"""
Configuration: ``settings`` (validated environment variables and ``.env``) and ``constants``
(graph labels, relationship types, ATT&CK tactic order).

Nothing is re-exported here on purpose: ``cyber_attack_chain.config.settings`` is the module that
holds the ``settings`` object, and the package must not hide the module behind it.
"""
