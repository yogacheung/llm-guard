"""
This plugin searches for Home Assistant Long-Lived Access Tokens and ESPHome API/OTA keys.
"""

import re

try:
    from detect_secrets.plugins.base import RegexBasedDetector
except ImportError:
    class RegexBasedDetector:
        pass


class HomeAssistantESPHomeDetector(RegexBasedDetector):
    """Scans for Home Assistant LLATs and ESPHome encryption/OTA keys."""

    @property
    def secret_type(self) -> str:
        return "HomeAssistant/ESPHome Secret"

    @property
    def denylist(self) -> list[re.Pattern]:
        return [
            re.compile(
                r"(?i)(home.?assistant|hass)[\W_]*(token|llat|bearer)\s*[:='\"]+\s*eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
            ),
            re.compile(
                r"(?i)esphome[\W_]*(api|encryption|ota)[\W_]*(key|password)\s*[:='\"]+\s*[A-Za-z0-9+/=_-]{16,}"
            ),
        ]
