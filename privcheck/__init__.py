"""privcheck — code-grounded privacy-law evidence packs."""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("privcheck")
except PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"
