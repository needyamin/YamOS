#!/bin/sh
# Audited direct Git-pull deployment (zero .json manifests required).
# Usage: deploy-git.sh <site> <repo_url> <branch> <allowed_signers>
set -eu
SITE="${1:-citizen-portal}"
REPO="${2:?repo URL required}"
BRANCH="${3:-main}"
SIGNERS="${4:-/etc/yamos/git-allowed-signers}"
exec /bin/yamfleetd git-pull --site "$SITE" --repo "$REPO" --branch "$BRANCH" \
  --allowed-signers "$SIGNERS" --require-signed 1
