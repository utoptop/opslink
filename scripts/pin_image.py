"""Render a Compose override for an operator-verified registry manifest digest."""
import re
import sys

if len(sys.argv) != 2 or not re.fullmatch(r'sha256:[0-9a-f]{64}', sys.argv[1]):
    sys.exit('Expected a verified sha256:<64 lowercase hex digits> manifest digest')
print(f"""services:
  aegis-ssh:
    image: utoptop/opslink:3.0.1@{sys.argv[1]}""")
