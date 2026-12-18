"""Reference client for CyberArk PAM integration patterns.

This package is a demo. It is not a CyberArk product and it is not tied to any
real environment. See the repository README before pointing it at a lab PVWA.
"""

from __future__ import annotations

__version__ = "0.1.0"

from pam_patterns.ccp import CcpClient
from pam_patterns.conjur import ConjurClient
from pam_patterns.errors import ApiError, ConfigError, PamError, SecretUnavailable, UsageError
from pam_patterns.providers import CcpPasswordProvider, ConjurVariableProvider, SecretProvider
from pam_patterns.pvwa import PvwaClient

__all__ = [
    "ApiError",
    "CcpClient",
    "CcpPasswordProvider",
    "ConfigError",
    "ConjurClient",
    "ConjurVariableProvider",
    "PamError",
    "PvwaClient",
    "SecretProvider",
    "SecretUnavailable",
    "UsageError",
    "__version__",
]
