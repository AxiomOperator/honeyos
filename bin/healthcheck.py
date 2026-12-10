"""Container health check: the backend and the frontend must both answer.

Talks to the processes directly (gunicorn on 8000, Next.js on 3000), not
through Caddy, so the result does not depend on the TLS mode.  Caddy itself
is covered by start.sh, which stops the container if any process exits.
"""

import sys
import urllib.error
import urllib.request

CHECKS = (
    "http://127.0.0.1:8000/health",
    "http://127.0.0.1:3000/",
)


def main() -> int:
    for url in CHECKS:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                if resp.status >= 500:
                    print(f"unhealthy: {url} returned {resp.status}")
                    return 1
        except urllib.error.HTTPError as exc:
            if exc.code >= 500:
                print(f"unhealthy: {url} returned {exc.code}")
                return 1
        except Exception as exc:  # connection refused, timeout, ...
            print(f"unhealthy: {url}: {exc}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
