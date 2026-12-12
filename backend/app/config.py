"""Settings, read from the environment and an optional .env file in the repo root."""

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TOKEN = "change-me"

NETWORKS = {31337: "local", 127823: "shadownet"}


@dataclass(frozen=True)
class Settings:
    registry_url: str
    chain_rpc: str
    chain_id: int
    agent_token: str
    explorer_url: str | None
    data_dir: Path
    keys_dir: Path
    exchange_url: str = "http://127.0.0.1:8080"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "witness.db"

    def network(self, chain_id: int) -> str:
        return NETWORKS.get(chain_id, str(chain_id))


def _load_env_file(path: Path) -> None:
    """Real environment variables win over the file."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and not key.lstrip().startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def load_settings() -> Settings:
    _load_env_file(ROOT / ".env")
    env = os.environ.get
    return Settings(
        registry_url=env("REGISTRY_URL", "http://127.0.0.1:6060").rstrip("/"),
        chain_rpc=env("CHAIN_RPC", "http://127.0.0.1:8545"),
        chain_id=int(env("CHAIN_ID", "31337")),
        agent_token=env("WITNESS_AGENT_TOKEN", DEFAULT_TOKEN),
        explorer_url=(env("EXPLORER_URL") or "").rstrip("/") or None,
        data_dir=Path(env("WITNESS_DATA_DIR") or ROOT / "backend" / "data"),
        keys_dir=Path(env("WITNESS_KEYS_DIR") or ROOT / "backend" / "keys"),
        exchange_url=env("EXCHANGE_URL", "http://127.0.0.1:8080").rstrip("/"),
    )
