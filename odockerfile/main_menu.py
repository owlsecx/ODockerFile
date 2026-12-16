from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_compose, module_demo, module_dockerfile, module_explain, module_last, module_rules, module_settings, module_templates, module_tree
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Lint Dockerfile",     "FROM, USER, ADD, secrets, RUN, HEALTHCHECK"),
    ("2",  C.GREEN,   "Lint Compose",        "privileged, caps, host ns, mounts, ports"),
    ("3",  C.GREEN,   "Scan Project Tree",   "discover all Dockerfiles & compose files"),
    ("4",  C.CYAN,    "Rule Catalogue",      "all rules with CIS / CWE mapping"),
    ("5",  C.CYAN,    "Explain Rule",        "rationale & remediation for a rule id"),
    ("6",  C.MAGENTA, "Hardened Templates",  "secure Dockerfile / compose skeletons"),
    ("7",  C.MAGENTA, "Last Report",         "summary & export TXT/MD/JSON/CSV/SARIF"),
    ("8",  C.BLUE,    "Self-Test Demo",      "weak vs hardened fixtures"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, CI gate, registries ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_dockerfile,
    "2":  module_compose,
    "3":  module_tree,
    "4":  module_rules,
    "5":  module_explain,
    "6":  module_templates,
    "7":  module_last,
    "8":  module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
