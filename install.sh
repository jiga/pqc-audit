#!/usr/bin/env bash
# Install the pqc-audit skill (and per-agent command wrappers) for Claude Code, Codex, Grok Build (formerly Cursor),
# the legacy cursor-agent CLI, OpenCode, Pi and Gemini CLI.
#
#   ./install.sh                          # the agents found on PATH, user scope, symlinks to this checkout
#   ./install.sh --agent claude,opencode  # claude|codex|grok|cursor|opencode|pi|gemini, or auto (default) / all
#   ./install.sh --scope project --project-dir ~/src/myapp
#   ./install.sh --copy                   # copy instead of symlink (no dependency on this checkout)
#   ./install.sh --uninstall              # remove what this script installed
#   ./install.sh --dry-run                # show what would happen
#
# Idempotent. Never overwrites files it did not create unless --force is given.
set -euo pipefail

SRC="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL="$SRC/skills/pqc-audit"
MARKER=".pqc-audit-install"     # inside a copied skill directory
MANIFEST=".pqc-audit-files"     # per wrapper directory: "<file> <checksum>" of each copy written by this script
REGISTRY=".pqc-audit-agents"    # beside the shared skill: the agents installed against it
KNOWN="claude codex grok cursor opencode pi gemini"
SHARED="codex grok opencode pi gemini"   # these all read <agents-skills>/pqc-audit

AGENTS="auto"; SCOPE="user"; MODE="link"; ACTION="install"; DRY=0; FORCE=0; PROJECT="$PWD"

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --agent|--agents) AGENTS="${2:?}"; shift 2 ;;
    --scope) SCOPE="${2:?}"; shift 2 ;;
    --project-dir) PROJECT="${2:?}"; shift 2 ;;
    --copy) MODE="copy"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    --dry-run) DRY=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 2 ;;
  esac
done

case "$SCOPE" in user|project) ;; *) echo "--scope must be user or project" >&2; exit 2 ;; esac
detect() {  # the supported agents whose CLI is on PATH (cursor: the legacy cursor-agent CLI or the `cursor` launcher)
  local a found=""
  for a in $KNOWN; do
    case "$a" in
      cursor) command -v cursor-agent >/dev/null 2>&1 || command -v cursor >/dev/null 2>&1 || continue ;;
      *) command -v "$a" >/dev/null 2>&1 || continue ;;
    esac
    found="$found,$a"
  done
  printf '%s' "${found#,}"
}

if [ "$AGENTS" = "auto" ]; then
  if [ "$ACTION" = uninstall ]; then
    AGENTS="all"     # removal only touches files this script installed, whether or not the agent is still there
  else
    AGENTS="$(detect)"
    if [ -z "$AGENTS" ]; then
      echo "no supported agent CLI found on PATH (claude, codex, grok, cursor-agent, opencode, pi, gemini)." >&2
      echo "Name one with --agent, or see README 'Agents without skill support'." >&2
      exit 2
    fi
  fi
fi
[ "$AGENTS" = "all" ] && AGENTS="${KNOWN// /,}"
IFS=',' read -r -a LIST <<< "$AGENTS"
# check the whole list first: a typo must not leave a half-done install behind
for a in "${LIST[@]}"; do
  case " $KNOWN " in *" $a "*) ;; *) echo "unknown agent: '$a' (claude|codex|grok|cursor|opencode|pi|gemini|auto|all)" >&2; exit 2 ;; esac
done
[ -f "$SKILL/SKILL.md" ] || { echo "SKILL.md not found under $SKILL" >&2; exit 1; }
if [ "$ACTION" = install ]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "warning: python3 not found; the audit engine needs Python 3.9+" >&2
  elif ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    echo "$(python3 -V 2>&1) is too old: the audit engine needs Python 3.9+ (install a newer python3 first)" >&2
    exit 1
  fi
  if [ "$MODE" = link ]; then
    # links into a temporary checkout dangle once it is deleted: an agent that cloned into a temp dir wants --copy
    for t in "${TMPDIR:-/tmp}" /tmp; do
      t="$(cd -P "$t" 2>/dev/null && pwd)" || continue
      case "$SRC/" in "${t%/}/"*)
        echo "WARNING: this checkout is in a temporary directory ($SRC). Symlinks to it break when it is deleted;" >&2
        echo "WARNING: re-run with --copy unless you keep this checkout." >&2
        break ;;
      esac
    done
  fi
fi

if [ "$SCOPE" = "project" ]; then
  PROJECT="$(cd "$PROJECT" && pwd)"
  B="$PROJECT"
  CLAUDE_SKILLS="$B/.claude/skills"; AGENTS_SKILLS="$B/.agents/skills"; CURSOR_SKILLS="$B/.cursor/skills"
  OPENCODE_CMDS="$B/.opencode/commands"; PI_PROMPTS="$B/.pi/prompts"; GEMINI_CMDS="$B/.gemini/commands"
else
  CLAUDE_SKILLS="$HOME/.claude/skills"; AGENTS_SKILLS="$HOME/.agents/skills"; CURSOR_SKILLS="$HOME/.cursor/skills"
  OPENCODE_CMDS="${XDG_CONFIG_HOME:-$HOME/.config}/opencode/commands"
  PI_PROMPTS="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}/prompts"; GEMINI_CMDS="$HOME/.gemini/commands"
fi

run() { if [ "$DRY" = 1 ]; then echo "  would: $*"; else "$@"; fi; }
say() { printf '%s\n' "$*"; }
in_list() { case " ${LIST[*]} " in *" $1 "*) return 0 ;; esac; return 1; }
fsum() { cksum < "$1" | awk '{print $1 "-" $2}'; }

# ours <path> <source>: true if <path> was put there by this script (symlink to <source>, a copy we marked or
# that is identical, or a copy recorded in the manifest and unedited since: its source may have changed in an upgrade)
ours() {
  local p="$1" s="$2"
  if [ -L "$p" ]; then [ "$(readlink "$p")" = "$s" ]; return; fi
  if [ -d "$p" ]; then [ -f "$p/$MARKER" ]; return; fi
  if [ -f "$p" ]; then
    cmp -s "$p" "$s" && return 0
    grep -qxF "$(basename "$p") $(fsum "$p")" "$(dirname "$p")/$MANIFEST" 2>/dev/null; return
  fi
  return 1
}

manifest() {  # manifest <file> [add]: forget <file> in its directory's manifest; with "add", record its checksum
  local m n
  m="$(dirname "$1")/$MANIFEST"; n="$(basename "$1")"
  if [ -f "$m" ]; then awk -v n="$n" '$1 != n' "$m" > "$m.tmp" && mv "$m.tmp" "$m"; fi
  if [ "${2:-}" = add ]; then printf '%s %s\n' "$n" "$(fsum "$1")" >> "$m"; fi
  if [ -f "$m" ] && [ ! -s "$m" ]; then rm -f "$m"; fi
}

place() {  # place <source> <dest>
  local s="$1" d="$2"
  if [ -e "$d" ] || [ -L "$d" ]; then
    if [ "$MODE" = "link" ] && [ -L "$d" ] && [ "$(readlink "$d")" = "$s" ]; then say "  ok      $d"; return; fi
    if ours "$d" "$s" || [ "$FORCE" = 1 ]; then
      run rm -rf "$d"
    else
      say "  SKIP    $d exists and was not installed by pqc-audit (use --force to replace)"; return
    fi
  fi
  run mkdir -p "$(dirname "$d")"
  if [ "$MODE" = "link" ]; then
    run ln -s "$s" "$d"
  elif [ -d "$s" ]; then
    run cp -R "$s" "$d"
    if [ "$DRY" = 0 ]; then
      find "$d" -name '__pycache__' -type d -prune -exec rm -rf {} +
      printf 'installed from %s\n' "$SRC" > "$d/$MARKER"
    fi
  else
    run cp "$s" "$d"
  fi
  if [ -f "$s" ] && [ "$DRY" = 0 ]; then
    if [ "$MODE" = copy ]; then manifest "$d" add; else manifest "$d"; fi
  fi
  [ "$DRY" = 1 ] || say "  $MODE    $d"
}

remove() {  # remove <source> <dest>
  local s="$1" d="$2"
  if [ ! -e "$d" ] && [ ! -L "$d" ]; then return; fi
  if ! ours "$d" "$s" && [ "$FORCE" = 0 ]; then say "  SKIP    $d was not installed by pqc-audit"; return; fi
  if [ "$DRY" = 1 ]; then say "  would remove $d"; return; fi
  rm -rf "$d"
  if [ -f "$s" ]; then manifest "$d"; fi
  say "  removed $d"
}

do_skill() {  # do_skill <skills-dir>
  if [ "$ACTION" = install ]; then place "$SKILL" "$1/pqc-audit"; else remove "$SKILL" "$1/pqc-audit"; fi
}

wrappers() {  # wrappers <agent>: set W_SRC W_DEST W_EXT; false for agents without command wrappers
  case "$1" in
    opencode) W_SRC=integrations/opencode/commands; W_DEST="$OPENCODE_CMDS"; W_EXT=md ;;
    pi)       W_SRC=integrations/pi/prompts; W_DEST="$PI_PROMPTS"; W_EXT=md ;;
    gemini)   W_SRC=integrations/gemini/commands; W_DEST="$GEMINI_CMDS"; W_EXT=toml ;;
    *) return 1 ;;
  esac
}

do_cmds() {  # do_cmds <agent>
  local f
  wrappers "$1" || return 0
  for f in "$SRC/$W_SRC"/*."$W_EXT"; do
    [ -f "$f" ] || continue
    if [ "$ACTION" = install ]; then place "$f" "$W_DEST/$(basename "$f")"; else remove "$f" "$W_DEST/$(basename "$f")"; fi
  done
}

# other_users: agents not in this run that still read the shared skill - in the registry, or with our wrappers
# installed (installs made before the registry existed)
other_users() {
  local a f users=""
  for a in $SHARED; do
    in_list "$a" && continue
    if grep -qx "$a" "$AGENTS_SKILLS/$REGISTRY" 2>/dev/null; then users="$users $a"; continue; fi
    wrappers "$a" || continue
    for f in "$SRC/$W_SRC"/*."$W_EXT"; do
      if ours "$W_DEST/$(basename "$f")" "$f"; then users="$users $a"; break; fi
    done
  done
  printf '%s' "${users# }"
}

register() {  # register add|drop: record or forget this run's agents in the shared-skill registry
  local reg="$AGENTS_SKILLS/$REGISTRY" a keep=""
  [ "$DRY" = 1 ] && return 0
  for a in $SHARED; do
    if in_list "$a"; then
      if [ "$1" = add ]; then keep="$keep$a"$'\n'; fi
    elif grep -qx "$a" "$reg" 2>/dev/null; then
      keep="$keep$a"$'\n'
    fi
  done
  if [ -n "$keep" ]; then mkdir -p "$AGENTS_SKILLS"; printf '%s' "$keep" > "$reg"; else rm -f "$reg"; fi
}

# The shared skill is a real directory while Grok Build reads it: its desktop app comes from Cursor, whose skill
# loader skips symlinked folders. A copy works for every other agent, so a later link-mode run keeps it a copy.
shared_mode() {
  if in_list grok || grep -qx grok "$AGENTS_SKILLS/$REGISTRY" 2>/dev/null; then say copy; else say "$MODE"; fi
}

SHARED_DONE=0; SHARED_MODE="$MODE"
shared_skill() {  # once per run; on uninstall, keep the skill while an agent outside this run still uses it
  local users m
  [ "$SHARED_DONE" = 1 ] && return
  SHARED_DONE=1
  if [ "$ACTION" = install ]; then
    SHARED_MODE="$(shared_mode)"; m="$MODE"; MODE="$SHARED_MODE"; do_skill "$AGENTS_SKILLS"; MODE="$m"
    register add; return
  fi
  users="$(other_users)"
  if [ -z "$users" ]; then
    do_skill "$AGENTS_SKILLS"
  elif [ -e "$AGENTS_SKILLS/pqc-audit" ] || [ -L "$AGENTS_SKILLS/pqc-audit" ]; then
    say "  kept    $AGENTS_SKILLS/pqc-audit (still used by: $users)"
  fi
  register drop
}

skill_dir() {  # skill_dir <agent>: where that agent's copy of the skill lives
  case "$1" in claude) say "$CLAUDE_SKILLS" ;; cursor) say "$CURSOR_SKILLS" ;; *) say "$AGENTS_SKILLS" ;; esac
}

say "pqc-audit: $ACTION ($SCOPE scope, ${MODE}) from $SRC"
for a in "${LIST[@]}"; do
  say "[$a]"
  case "$a" in
    claude) do_skill "$CLAUDE_SKILLS" ;;
    cursor)  # cursor-agent lists only real directories under .cursor/skills (a symlinked skill is skipped): always copy
      m="$MODE"; MODE=copy; do_skill "$CURSOR_SKILLS"; MODE="$m" ;;
    *) shared_skill; do_cmds "$a" ;;
  esac
done

if [ "$ACTION" = install ] && [ "$DRY" = 0 ]; then
  say ""
  say "Done. Invoke it with:"
  for a in "${LIST[@]}"; do
    case "$a" in
      claude)   say "  Claude Code  /pqc-audit  (the plugin route adds /pqc-audit:audit, :infra, :report)" ;;
      codex)    if [ "$SHARED_MODE" = link ]; then n="  (a symlinked install is listed as pqc-audit:pqc-audit, see --copy)"; else n=""; fi
                say "  Codex        \$pqc-audit or /skills$n" ;;
      grok)     say "  Grok Build   /pqc-audit  (the grok terminal and the desktop app)" ;;
      cursor)   say "  cursor-agent /pqc-audit" ;;
      opencode) say "  OpenCode     /pqc-audit, /pqc-infra, /pqc-report" ;;
      pi)       say "  Pi           /pqc-audit, /pqc-infra, /pqc-report  (or /skill:pqc-audit)" ;;
      gemini)   say "  Gemini CLI   /pqc-audit, /pqc-infra, /pqc-report" ;;
    esac
  done
  say "Or just ask for a post-quantum readiness audit. Restart the agent (or /reload in Pi) so it picks up the skill."
  say "Verify:  python3 \"$(skill_dir "${LIST[0]}")/pqc-audit/scripts/pqc.py\" doctor"
fi
