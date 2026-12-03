import os
import sys
from pathlib import Path

def default_database_path():
    if sys.platform == "win32":
        folder = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "NetWatchSentinel"
    elif sys.platform == "darwin":
        folder = Path.home() / "Library/Application Support/NetWatchSentinel"
    else:
        folder = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "netwatch-sentinel"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "netwatch.db"

def list_interfaces():
    from scapy.all import get_if_list
    return get_if_list()
