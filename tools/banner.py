#!/usr/bin/env python3
# =============================================================================
#  tools/banner.py -- PsypherLabs banner (Python / rich).
#
#  This is the original `rich` banner. The running bash toolkit uses the ANSI
#  rendering in lib/banner.sh instead; this file is kept verbatim so you can
#  drop it into a Python entry point. Requires:  pip install rich
#
#  Usage:  python3 tools/banner.py
# =============================================================================

# ========== BANNER ==========
import os
from rich.console import Console
from rich.text import Text

# Same branding knobs as lib/banner.sh; rich honours NO_COLOR automatically.
TOOL_NAME = os.environ.get("BANNER_TOOL_NAME", "CertForge")
TOOL_VERSION = os.environ.get("TOOL_VERSION", "1.0.0")
BRAND = "PsypherLabs"

console = Console(no_color=bool(os.environ.get("NO_COLOR")))


# ========== BANNER ==========
def show_banner():
    banner = Text()
    banner.append("\n")
    banner.append("               *               \n", style="bright_green")
    banner.append("              ***              \n", style="bright_green")
    banner.append("             *****             \n", style="bright_green")
    banner.append("            *******            \n", style="bright_green")
    banner.append("           *********           \n", style="bright_green")
    banner.append("          ***********          \n", style="bright_green")
    banner.append("         *****Psypher*****     \n", style="bright_green")
    banner.append("          *****Labs*****      \n", style="bright_green")
    banner.append("           ***********          \n", style="bright_green")
    banner.append("            *******            \n", style="bright_green")
    banner.append("             *****             \n", style="bright_green")
    banner.append("              ***              \n", style="bright_green")
    banner.append("               *               \n", style="bright_green")
    banner.append("\n", style="bright_green")
    banner.append(f" {TOOL_NAME} v{TOOL_VERSION} by {BRAND}    \n", style="bold magenta")
    console.print(banner)


# ========== MAIN SCRIPT ==========
if __name__ == "__main__":
    show_banner()
