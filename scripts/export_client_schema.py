"""Generate public OpenAPI from a fresh instance with a reserved example domain."""
import json
from pathlib import Path
import tempfile
from client_protocol_smoke import Service, ORIGIN

out = Path(__file__).resolve().parents[1] / 'docs/3.0.2/openapi.json'
with tempfile.TemporaryDirectory() as tmp:
    with Service(Path(tmp)).run() as hub:
        spec = hub.api('/client/openapi.json')
assert spec['servers'] == [{'url': ORIGIN}]
assert spec['openapi']=='3.1.0' and len(spec['paths']) == 31 and spec['info']['version']=='3.0.2'
out.parent.mkdir(exist_ok=True, parents=True)
out.write_text(json.dumps(spec, ensure_ascii=False, indent=2) + '\n')
print('Exported',len(spec['paths']),'operations')
