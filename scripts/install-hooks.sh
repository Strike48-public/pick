#!/usr/bin/env bash
# install-hooks.sh - Wire the versioned .githooks/ directory into this repo.
#
# Run once after cloning. This points git at the tracked hooks in .githooks/
# so pre-commit and commit-msg PII checks run automatically.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "Installing git hooks from .githooks/ ..."
git config core.hooksPath .githooks
chmod +x .githooks/* scripts/check-pii.sh

echo ""
echo "Hooks installed. The following hooks will run on every commit:"
echo "  - pre-commit: scans staged changes for customer names (PII) and secrets (gitleaks, if installed)"
echo "  - commit-msg: scans commit messages for customer names (PII)"

echo ""
# Report where the PII hooks will get their name list. Do NOT seed a
# placeholder .pii-names.local: it would override the shared list that
# `just pii-pull` writes (scripts/check-pii.sh reads $PII_NAMES, $PII_NAMES_FILE,
# .pii-names.local, then the shared list). Without any list the hooks block.
SHARED_PII_LIST="${XDG_CONFIG_HOME:-${HOME:-}/.config}/strike48/pii-names"
if [[ -f "$REPO_ROOT/.pii-names.local" ]]; then
    echo "NOTE: .pii-names.local overrides the shared PII list; delete it to use $SHARED_PII_LIST."
elif [[ ! -f "$SHARED_PII_LIST" ]]; then
    echo "No PII name list yet: run 'just pii-pull' (needs access to Strike48/dev-secrets)."
    echo "Until then the PII hooks block every commit."
fi

echo ""
echo "To disable: git config --unset core.hooksPath"
