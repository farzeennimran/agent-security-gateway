"""Records a hash of every MCP tool, after you have reviewed them. Run again when a tool changes.

python scripts/pin_tools.py          update config/tools.lock.json
python scripts/pin_tools.py --check  fail if the file is out of date (used in CI)
"""

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "services/gateway"), str(ROOT / "services/mcp_helpdesk")]

from mcp import Client  # noqa: E402
from server import mcp as helpdesk  # noqa: E402

from app.mcp_tools import fingerprint  # noqa: E402

LOCK = ROOT / "config/tools.lock.json"


async def main() -> int:
    async with Client(helpdesk) as client:
        tools = (await client.list_tools()).tools
    current = {t.name: fingerprint(t.name, t.description, t.input_schema) for t in sorted(tools, key=lambda t: t.name)}
    if "--check" in sys.argv:
        ok = LOCK.exists() and json.loads(LOCK.read_text()) == current
        print(
            "tools.lock.json is up to date" if ok else "tools.lock.json is out of date: review, then run pin_tools.py"
        )
        return 0 if ok else 1
    LOCK.write_text(json.dumps(current, indent=2) + "\n")
    print(f"pinned {len(current)} tools")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
