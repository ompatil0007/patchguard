"""PatchGuard — offline, deterministic, CodeRabbit-style diff review agent."""
from .config import Config
from .diff import parse_diff
from .engine import review_diff
from .models import Finding, ReviewResult, Severity
__version__ = "1.0.0"
__all__ = ["Config","parse_diff","review_diff","Finding","ReviewResult","Severity","__version__"]
