"""Load login-analyzer's detection logic without modifying or copying it.

The module is imported from ../login-analyzer/login_analyzer.py with importlib.
Bytecode writing is turned off during the import so nothing is written into
the login-analyzer folder.
"""
import importlib.util
import sys
from pathlib import Path

LA_PATH = Path(__file__).resolve().parent.parent.parent / "login-analyzer" / "login_analyzer.py"
_MODULE_NAME = "soc_grc_login_analyzer"


def load():
    if _MODULE_NAME in sys.modules:
        return sys.modules[_MODULE_NAME]
    if not LA_PATH.is_file():
        raise RuntimeError("login-analyzer/login_analyzer.py was not found next to soc-grc-platform.")
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, LA_PATH)
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        sys.modules[_MODULE_NAME] = module  # dataclasses need the module registered
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(_MODULE_NAME, None)
        raise
    finally:
        sys.dont_write_bytecode = previous
    return module


la = load()
