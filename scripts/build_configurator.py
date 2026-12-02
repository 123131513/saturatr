#!/usr/bin/env python3
"""Rebuild the offline single-file configurator with exact companion scripts."""
from pathlib import Path
import base64, hashlib, json
root=Path(__file__).resolve().parents[1]
files=['saturatr_workflow.py','saturatr_wifi.py','saturatr_trace_export.py','saturatr_trace_export_light.py','saturatr_trace_mpshell.py','saturatr_repo_audit.py']
assets={n:{'b64':base64.b64encode((root/'scripts'/n).read_bytes()).decode(),'sha256':hashlib.sha256((root/'scripts'/n).read_bytes()).hexdigest()} for n in files}
html=(root/'docs/configurator.template.html').read_text().replace('/*__ASSETS__*/{}',json.dumps(assets,separators=(',',':')))
(root/'docs/configurator.html').write_text(html)
