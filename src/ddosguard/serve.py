"""Container entrypoint: create the nftables ruleset when that mode is on, then run uvicorn.

DDOSGUARD_HOST defaults to 127.0.0.1; the container sets 0.0.0.0 explicitly.
"""

from __future__ import annotations

import os
# subprocess only runs fixed nft setup commands, never a shell.
import subprocess  # nosec B404

import uvicorn

from ddosguard.mitigation import nft_setup_argv


def main() -> None:
    os.umask(0o007)  # audit DB files group-writable (group 0 in the image), never world-readable
    # With an enforcer socket the API holds no capabilities; the enforcer owns the ruleset.
    if os.environ.get("DDOSGUARD_MITIGATION_MODE") == "nftables" and not os.environ.get("DDOSGUARD_ENFORCER_SOCKET"):
        for argv in nft_setup_argv():
            subprocess.run(argv, check=True, shell=False)  # nosec B603
    uvicorn.run(
        "ddosguard.api:create_app", factory=True,
        host=os.environ.get("DDOSGUARD_HOST", "127.0.0.1"), port=int(os.environ.get("DDOSGUARD_PORT", "8000")),
        server_header=False, proxy_headers=False,
    )


if __name__ == "__main__":
    main()
