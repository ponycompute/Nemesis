"""Nemesis — an open-source autonomous Red Team AI agent framework.

Nemesis is built for **authorized, consent-based security testing only**. Every
engagement begins with an operator-approved scope and Rules of Engagement; the
framework default-denies any action against a target that is not explicitly in
scope. See ``nemesis.roe`` for the enforcement core and ``docs/ARCHITECTURE.md``
for the design.
"""

from .config import Profile, Settings, load_settings
from .graph import Engine, build_graph
from .roe import RulesOfEngagement, ScopeError

__version__ = "0.1.0"

__all__ = [
    "Engine",
    "build_graph",
    "Profile",
    "Settings",
    "load_settings",
    "RulesOfEngagement",
    "ScopeError",
    "__version__",
]
