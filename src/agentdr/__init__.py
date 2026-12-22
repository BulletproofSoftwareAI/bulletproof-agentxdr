"""Deprecated alias: the agentdr package is now agentxdr (renamed in 0.4.0; removed in 0.6.0).

``import agentdr`` and ``import agentdr.<module>`` return the very same module
objects as ``agentxdr`` and ``agentxdr.<module>``, so no module is loaded twice.
"""

import importlib
import importlib.abc
import importlib.util
import sys
import warnings

import agentxdr

_OLD, _NEW = "agentdr", "agentxdr"

warnings.warn("the agentdr package is now agentxdr; the alias will be removed in 0.6.0",
              DeprecationWarning, stacklevel=2)


class _AliasFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Resolves ``agentdr.<name>`` to the real ``agentxdr.<name>`` module."""

    alias_of = _NEW

    def find_spec(self, fullname, path=None, target=None):
        if not fullname.startswith(_OLD + "."):
            return None
        return importlib.util.spec_from_loader(fullname, self)

    def create_module(self, spec):
        module = importlib.import_module(_NEW + spec.name[len(_OLD):])
        spec.loader_state = module.__spec__
        return module

    def exec_module(self, module):
        # The import system stamps the alias spec on the module; restore its own.
        module.__spec__ = module.__spec__.loader_state


if not any(getattr(finder, "alias_of", None) == _NEW for finder in sys.meta_path):
    sys.meta_path.insert(0, _AliasFinder())
sys.modules[__name__] = agentxdr
