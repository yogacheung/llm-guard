import importlib.util
import os
import unittest

_PLUGINS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "llm_guard", "input_scanners", "secrets_plugins")
)


def _load_plugin(filename: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, os.path.join(_PLUGINS_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestIoTSecretPlugins(unittest.TestCase):
    def test_lorawan_detector(self):
        det = _load_plugin("lorawan.py", "lorawan_plugin").LoRaWANDetector()
        sample = "LoRaWAN AppKey: 0123456789abcdef0123456789abcdef"
        self.assertTrue(any(p.search(sample) for p in det.denylist))
        self.assertFalse(any(p.search("LoRaWAN channel 868MHz") for p in det.denylist))

    def test_rtsp_onvif_detector(self):
        det = _load_plugin("rtsp_onvif.py", "rtsp_plugin").RTSPOnvifDetector()
        self.assertTrue(any(p.search("rtsp://admin:camPass99@192.168.1.20:554/h264") for p in det.denylist))
        self.assertTrue(any(p.search("onvif_password = mySecretCam1") for p in det.denylist))
        self.assertFalse(any(p.search("rtsp://192.168.1.20:554/public") for p in det.denylist))

    def test_homeassistant_esphome_detector(self):
        det = _load_plugin("homeassistant_esphome.py", "ha_plugin").HomeAssistantESPHomeDetector()
        ha_sample = "home_assistant_token: eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiIxMjM0NTY3ODkwIn0"
        esp_sample = "esphome_encryption_key: ABCDEFGHIJKLMNOPQRSTUVWXYZ012345=="
        self.assertTrue(any(p.search(ha_sample) for p in det.denylist))
        self.assertTrue(any(p.search(esp_sample) for p in det.denylist))
        self.assertFalse(any(p.search("esphome sensor temperature 22C") for p in det.denylist))


if __name__ == "__main__":
    unittest.main()
