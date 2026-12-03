"""
This plugin searches for LoRaWAN OTAA/ABP cryptographic keys (AppKey, NwkSKey, AppSKey).
"""

import re

try:
    from detect_secrets.plugins.base import RegexBasedDetector
except ImportError:
    class RegexBasedDetector:  # Lightweight fallback for standalone testing
        pass


class LoRaWANDetector(RegexBasedDetector):
    """Scans for LoRaWAN 128-bit session and application keys."""

    @property
    def secret_type(self) -> str:
        return "LoRaWAN Key"

    @property
    def denylist(self) -> list[re.Pattern]:
        return [
            re.compile(
                r"(?i)(lorawan[\W_]*)?(appkey|nwkskey|appskey|nwkkey)\s*[:='\"]+\s*[0-9a-fA-F]{32}\b"
            ),
        ]
