"""Shared setup: config and models talk to PostgreSQL at import time, so stub them."""
import sys
import types
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.modules["config"] = mock.MagicMock()


def _unavailable(*_args, **_kwargs):
    raise NotImplementedError("models.py is stubbed in the unit tests: patch the function you need")


# A plain module (not a MagicMock): patch.object restores attributes of a MagicMock badly.
models = types.ModuleType("models")
for _name in ("get_password_hash", "upsert_user", "load_certs", "migrate", "mfa_state", "begin_totp",
              "enable_totp", "set_recovery", "disable_totp", "use_totp_step", "set_password", "get_certificate_der"):
    setattr(models, _name, _unavailable)
sys.modules["models"] = models
