"""``python -m auditor`` 命令行入口。

子命令：
  run            端到端跑完整审计（默认），写 artifacts/ 与 recordings/
  build-fixtures 重新生成 rules/ 与 tables/ 确定性夹具
  change-log     只生成单条规则变更断点记录到 recordings/
  replay <json>  用独立小解释器复算一份证明（也可用 python -m auditor.replay）
  help           显示帮助
"""

from __future__ import annotations

import sys
from typing import List, Optional


def _fix_stdout() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass


def help_text() -> str:
    return __doc__


def main(argv: Optional[List[str]] = None) -> int:
    _fix_stdout()
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "run"
    rest = argv[1:]

    if cmd in ("run", "all"):
        from .run_all import run_all, print_console_summary

        report = run_all()
        print_console_summary(report)
        return 0 if report["all_checks_ok"] else 1

    if cmd == "build-fixtures":
        from .run_all import ROOT
        from .tables import build_fixture_files

        paths = build_fixture_files(ROOT)
        for key, p in paths.items():
            print(f"[fixture] {key}: {p.relative_to(ROOT)}")
        return 0

    if cmd == "change-log":
        from .change_log import main as cl_main

        return cl_main()

    if cmd == "replay":
        from .replay import main as replay_main

        return replay_main(rest)

    if cmd in ("help", "-h", "--help"):
        print(help_text())
        return 0

    print(f"未知子命令：{cmd}\n{help_text()}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
