"""Evidence-preserving transcript normalization."""

import unicodedata


def normalize_content(content: str) -> str:
    """Create a normalized processing representation while retaining original evidence."""
    return " ".join(unicodedata.normalize("NFC", content).split())
