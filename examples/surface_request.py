#!/usr/bin/env python3
"""Send one informational request to an already authorized local BEAR service."""
import json
import os
import socket
from pathlib import Path
path = Path(os.environ["XDG_RUNTIME_DIR"]) / "bear" / "bear.sock"
request = {"contract": "bear.surface.request.v1", "request_id": "example-info-1",
           "type": "chat.submit", "query": "What can you currently help me with?"}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(5)
    client.connect(str(path))
    client.sendall((json.dumps(request) + "\n").encode())
    with client.makefile("r", encoding="utf-8") as response:
        print(response.readline().rstrip())
