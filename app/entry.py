"""Packaged desktop and console entry points with a fixed set of worker actions."""
import sys

import change_ip
import filters
import guard
import preflight
import runtime
import start_window


def main():
    runtime.run_system_tools_safely()
    if len(sys.argv) == 1:
        start_window.main()
        return 0
    jobs = {"filters": filters.main, "guard": guard.main, "change_ip": change_ip.main}
    if len(sys.argv) < 3 or sys.argv[1] != "--tool" or sys.argv[2] not in jobs:
        return 2
    name = sys.argv[2]
    sys.argv[1:3] = []
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            stream.reconfigure(encoding="utf-8")
    try:
        return jobs[name]()
    except preflight.CheckFailed as exc:
        guard.report("FAIL:" + (exc.stage or "检查"), str(exc))
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        if name == "guard":
            guard.report("FAIL", str(exc))
        else:
            print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
