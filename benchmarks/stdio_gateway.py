"""Isolated benchmark gateway launcher; never loads the user's runtime policy."""

import asyncio
import base64
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from pydantic import SecretStr
from veilgate.config.settings import VeilgateSettings
from veilgate.gateway import create_gateway_pipeline, create_gateway_server
from benchmarks.run_evaluation import quiet_logs


async def main():
    folder = Path(sys.argv[1]).resolve()
    settings = VeilgateSettings(_env_file=None, policy_path=folder / "policy.yaml",
        learned_policy_path=folder / "policy.learned.yaml", db_path=folder / "gateway.db",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
        approval_timeout_seconds=1)
    pipeline, _ = await create_gateway_pipeline(settings)
    quiet_logs()
    await create_gateway_server(settings, pipeline).run_async(transport="stdio", show_banner=False)


if __name__ == "__main__":
    asyncio.run(main())
