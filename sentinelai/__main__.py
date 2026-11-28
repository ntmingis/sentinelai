"""`python -m sentinelai <command>`: product-level entry point (D-073). Commands: audit-rules."""
import sys

COMMANDS = {"audit-rules": "sentinelai.audit_rules"}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in COMMANDS:
        print("usage: python -m sentinelai {" + ",".join(COMMANDS) + "} [options]", file=sys.stderr)
        return 2
    import importlib
    return importlib.import_module(COMMANDS[argv[0]]).main(argv[1:])


if __name__ == "__main__":
    sys.exit(main())
