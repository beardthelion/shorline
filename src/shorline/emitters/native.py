import json

from shorline.models import ScanResult


def render_native(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), sort_keys=True, indent=2) + "\n"
