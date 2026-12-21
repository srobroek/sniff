#!/usr/bin/env bash
# The one check for the generated skills and harness bundles: regenerate them, then fail on any
# difference from the commit. Run it on a clean tree, in CI and pre-push. Needs the Bun in
# .tool-versions (the bundle builder refuses any other).
set -euo pipefail
cd "$(dirname "$0")/.."

paths=(skills .claude .agents dist src/core/sniff-opengrep-hardcoded-values.yml)

bun run tools/generate-harness-skills.ts
bun run tools/build-harness-bundles.ts

git diff --exit-code -- "${paths[@]}"
status="$(git status --porcelain --untracked-files=all -- "${paths[@]}")"
if [ -n "$status" ]; then
  printf 'generated files differ from the commit:\n%s\n' "$status" >&2
  exit 1
fi
