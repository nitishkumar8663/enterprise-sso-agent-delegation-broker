"""Entry point: run the broker server on loopback.

Usage:
    python -m broker                  # serve on port 18796
    python -m broker --port 18796
"""

import argparse

from .server import DEFAULT_PORT, serve


def main():
    parser = argparse.ArgumentParser(description="SSO and agent "
                                                 "delegation broker")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    serve(port=args.port)


if __name__ == "__main__":
    main()
