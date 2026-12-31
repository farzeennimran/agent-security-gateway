"""Creates .env from .env.example with random secrets. Never overwrites an existing .env."""

import os
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
target = ROOT / ".env"

if target.exists():
    raise SystemExit(".env already exists, so nothing was changed.")

text = (ROOT / ".env.example").read_text()
for name in re.findall(r"^(\w+(?:_SECRET|_PASSWORD|_TOKEN|MASTER_KEY))=$", text, re.M):
    prefix = "sk-" if name == "LITELLM_MASTER_KEY" else ""
    text = re.sub(rf"^{name}=$", f"{name}={prefix}{secrets.token_hex(24)}", text, flags=re.M)
with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
    f.write(text)
print("Created .env. Now open it and paste your Groq key after GROQ_API_KEY=")
