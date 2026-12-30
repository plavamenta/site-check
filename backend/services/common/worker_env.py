"""Environment passed to analysis subprocesses.

Workers handle untrusted content and need no provider keys, so they receive only
what a process needs to start and reach the network. This does not stop a
compromised worker from reading files the same user can read.
"""

import os

KEEP = {
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "LANG",
    "LANGUAGE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "PYTHONHOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
}


def worker_env():
    return {
        name: value
        for name, value in os.environ.items()
        if name.upper() in KEEP or name.startswith("LC_")
    }
