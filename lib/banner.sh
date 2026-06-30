#!/usr/bin/env bash
# =============================================================================
#  lib/banner.sh -- PsypherLabs startup banner for the toolkit.
#  Sourced by toolkit.sh; show_banner is called once at program start.
#  This is the bash/ANSI rendering of the Python `rich` banner shipped in
#  tools/banner.py (use that one if you build a Python front-end).
#
#  Colours are disabled automatically when stdout is not a TTY or NO_COLOR is
#  set, so piped/redirected output stays clean.
# =============================================================================

# Branding. Override the tool name with BANNER_TOOL_NAME=... if you fork it.
BANNER_TOOL_NAME="${BANNER_TOOL_NAME:-CertForge}"
TOOL_VERSION="${TOOL_VERSION:-1.0.0}"
BRAND="PsypherLabs"

show_banner() {
  local G M R
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    G=$'\033[92m'      # bright green (the diamond)
    M=$'\033[1;35m'    # bold magenta (the tagline)
    R=$'\033[0m'       # reset
  else
    G=""; M=""; R=""
  fi

  printf '\n'
  printf '%s               *               %s\n' "$G" "$R"
  printf '%s              ***              %s\n' "$G" "$R"
  printf '%s             *****             %s\n' "$G" "$R"
  printf '%s            *******            %s\n' "$G" "$R"
  printf '%s           *********           %s\n' "$G" "$R"
  printf '%s          ***********          %s\n' "$G" "$R"
  printf '%s         *****Psypher*****     %s\n' "$G" "$R"
  printf '%s          *****Labs*****       %s\n' "$G" "$R"
  printf '%s           ***********          %s\n' "$G" "$R"
  printf '%s            *******            %s\n' "$G" "$R"
  printf '%s             *****             %s\n' "$G" "$R"
  printf '%s              ***              %s\n' "$G" "$R"
  printf '%s               *               %s\n' "$G" "$R"
  printf '\n'
  printf '%s   %s v%s  --  by %s%s\n' "$M" "$BANNER_TOOL_NAME" "$TOOL_VERSION" "$BRAND" "$R"
  printf '%s   LAB / CTF USE ONLY%s\n' "$M" "$R"
  printf '\n'
}
