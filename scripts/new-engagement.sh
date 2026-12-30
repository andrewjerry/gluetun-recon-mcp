#!/usr/bin/env bash
# Create a new engagement workspace directory with validated naming.
# Usage: ./scripts/new-engagement.sh [--force] <engagement-name>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENGAGEMENTS_DIR="${GLUETUN_RECON_ENGAGEMENTS_DIR:-$REPO_ROOT/engagements}"

FORCE=false
ARGS=()
for arg in "$@"; do
    case "$arg" in
        --force|-f) FORCE=true ;;
        --) shift; ARGS+=("$@"); break ;;
        -*) echo "Error: Unknown flag: $arg" >&2; exit 1 ;;
        *) ARGS+=("$arg") ;;
    esac
done

if [ "${#ARGS[@]}" -ne 1 ]; then
    echo "Usage: $0 [--force] <engagement-name>" >&2
    echo "Example: $0 example-lab-01" >&2
    exit 1
fi

ENGAGEMENT_NAME="${ARGS[0]}"

# Enforce the same strict pattern as gluetun_recon_mcp.validation.validate_engagement.
if ! [[ "$ENGAGEMENT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ ]]; then
    echo "Error: Invalid engagement name '$ENGAGEMENT_NAME'. Use 1-64 chars: [A-Za-z0-9_-], starting with alphanumeric." >&2
    exit 1
fi

ENGAGEMENT_DIR="$ENGAGEMENTS_DIR/$ENGAGEMENT_NAME"

if [ -d "$ENGAGEMENT_DIR" ]; then
    if [ "$FORCE" = true ]; then
        rm -rf "$ENGAGEMENT_DIR"
        TRACKER="$ENGAGEMENTS_DIR/.job_tracker.json"
        if [ -f "$TRACKER" ]; then
            python3 - "$TRACKER" "$ENGAGEMENT_NAME" <<'PY'
import json
import os
import sys
import tempfile
from pathlib import Path

tracker_path = Path(sys.argv[1])
engagement = sys.argv[2]
state = json.loads(tracker_path.read_text(encoding="utf-8"))
filtered = {k: v for k, v in state.items() if v.get("engagement") != engagement}
fd, tmp = tempfile.mkstemp(dir=tracker_path.parent, suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(filtered, handle, indent=2)
    os.replace(tmp, tracker_path)
except Exception:
    Path(tmp).unlink(missing_ok=True)
    raise
PY
        fi
    else
        echo "Error: Engagement '$ENGAGEMENT_NAME' already exists (use --force to recreate)" >&2
        exit 1
    fi
fi

mkdir -p \
    "$ENGAGEMENT_DIR/recon/subdomains" \
    "$ENGAGEMENT_DIR/recon/ports" \
    "$ENGAGEMENT_DIR/recon/technologies" \
    "$ENGAGEMENT_DIR/recon/dns" \
    "$ENGAGEMENT_DIR/enumeration/crawl" \
    "$ENGAGEMENT_DIR/enumeration/directories" \
    "$ENGAGEMENT_DIR/testing/nuclei" \
    "$ENGAGEMENT_DIR/notes" \
    "$ENGAGEMENT_DIR/reports"

cat > "$ENGAGEMENT_DIR/scope.md" <<EOF
# Scope — ${ENGAGEMENT_NAME}

## In-Scope Assets
- example.com (replace with authorized targets)

## Out-of-Scope
- All assets not explicitly listed above
EOF

printf '%s\n' "$ENGAGEMENT_NAME" > "$ENGAGEMENTS_DIR/.active-engagement"

echo "Created engagement: $ENGAGEMENT_NAME ($ENGAGEMENT_DIR)"
