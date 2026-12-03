"""
This plugin searches for RTSP and ONVIF surveillance camera credentials.
"""

import re

try:
    from detect_secrets.plugins.base import RegexBasedDetector
except ImportError:
    class RegexBasedDetector:
        pass


class RTSPOnvifDetector(RegexBasedDetector):
    """Scans for RTSP/ONVIF camera URIs with embedded credentials."""

    @property
    def secret_type(self) -> str:
        return "RTSP/ONVIF Credentials"

    @property
    def denylist(self) -> list[re.Pattern]:
        return [
            re.compile(r"(?i)rtsps?://[^:\s/]+:[^@\s/]+@"),
            re.compile(r"(?i)onvif[\W_]*(user(name)?|pass(word)?|secret)\s*[:='\"]+\s*[^\s'\"]{4,}"),
        ]
