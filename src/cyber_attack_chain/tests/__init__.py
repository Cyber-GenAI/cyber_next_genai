"""
The test package.

The tests must behave the same on every machine, so they must not read the developer's own
``.env`` file (it usually holds real credentials and settings).  Importing this package therefore
switches off the default ``env_file`` of ``Settings`` for the test process; a test that wants a
file passes ``_env_file=`` explicitly.  Production code is not affected: nothing imports this
package outside the tests.
"""
from cyber_attack_chain.config.settings import Settings

Settings.model_config["env_file"] = None
