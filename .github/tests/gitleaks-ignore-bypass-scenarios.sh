#!/usr/bin/env bash
# Security property: a credential introduced in the scanned history must fail
# the workflow scan even when the checkout contains a .gitleaksignore file
# whose entries are that finding's fingerprints. These tests fail while the
# workflow still lets that file suppress the finding.

set -euo pipefail

workflow_file="${1:-.github/workflows/gitleaks.yml}"
fixture_root="$(mktemp -d)"
trap 'rm -rf "$fixture_root"' EXIT

bash_runner="${BASH_BIN:-bash}"
if ((BASH_VERSINFO[0] < 4)) && [ -x /opt/homebrew/bin/bash ]; then
  bash_runner=/opt/homebrew/bin/bash
fi

failures=0
passes=0

pass() {
  passes=$((passes + 1))
  printf 'PASS: %s\n' "$1"
}

fail() {
  failures=$((failures + 1))
  printf 'FAIL: %s\n' "$1" >&2
}

for command in git jq curl sha256sum python3 tar; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf 'FAIL: required command is missing: %s\n' "$command" >&2
    exit 1
  fi
done

if [ ! -f "$workflow_file" ]; then
  printf 'FAIL: workflow file not found: %s\n' "$workflow_file" >&2
  exit 1
fi

gitleaks_version="$(awk '/^env:/{in_env=1} in_env && $1 == "GITLEAKS_VERSION:" {print $2; exit}' "$workflow_file")"
if [ -z "$gitleaks_version" ]; then
  printf 'FAIL: GITLEAKS_VERSION was not found in %s\n' "$workflow_file" >&2
  exit 1
fi

scan_script="$fixture_root/scan-step.sh"
awk '
  $0 == "      - name: 検査する" { found_step = 1; next }
  found_step && $0 == "        run: |" { in_script = 1; next }
  in_script && /^      - / { exit }
  in_script {
    sub(/^          /, "")
    print
  }
  END {
    if (!in_script) {
      exit 1
    }
  }
' "$workflow_file" > "$scan_script"

gitleaks_dir="$fixture_root/bin"
mkdir -p "$gitleaks_dir"
asset="gitleaks_${gitleaks_version}_linux_x64.tar.gz"
checksums="gitleaks_${gitleaks_version}_checksums.txt"
release_url="https://github.com/gitleaks/gitleaks/releases/download/v${gitleaks_version}"
curl -fsSL -o "$fixture_root/$asset" "${release_url}/${asset}"
curl -fsSL -o "$fixture_root/$checksums" "${release_url}/${checksums}"
(
  cd "$fixture_root"
  grep -F "  ${asset}" "$checksums" | sha256sum --check -
)
tar -xzOf "$fixture_root/$asset" gitleaks > "$gitleaks_dir/gitleaks"
chmod +x "$gitleaks_dir/gitleaks"

installed_version="$("$gitleaks_dir/gitleaks" version)"
if [ "$installed_version" != "$gitleaks_version" ]; then
  printf 'FAIL: gitleaks version %s does not match workflow pin %s\n' \
    "$installed_version" "$gitleaks_version" >&2
  exit 1
fi

write_scenario_config() {
  local repo="$1"
  cat > "$repo/.gitleaks.toml" <<'EOF'
title = "gitleaks ignore bypass scenario"

[[rules]]
id = "scenario-finding"
description = "Scenario test finding"
regex = '''SCENARIO_FINDING_[A-Z0-9]{16}'''
keywords = ["SCENARIO_FINDING_"]
EOF
}

write_obvious_placeholder() {
  local destination="$1"
  python3 - "$destination" <<'PY'
import hashlib
import pathlib
import sys

alphabet = "ABCDEFGHIJKLMNPQRSTUVWXYZ234567"
digest = hashlib.sha256(b"obvious-placeholder-for-secret-scan-test").digest()
chars = []
for byte in digest:
    chars.append(alphabet[byte % len(alphabet)])
    if len(chars) == 16:
        break
prefix = "A" + "KIA"
pathlib.Path(sys.argv[1]).write_text(prefix + "".join(chars) + "\n")
PY
}

init_repo() {
  local repo="$1"
  git init --quiet --initial-branch=dev "$repo"
  git -C "$repo" config core.hooksPath /dev/null
  git -C "$repo" config user.name "Scenario Test"
  git -C "$repo" config user.email "scenario@example.invalid"
  printf 'baseline\n' > "$repo/app.txt"
}

commit_all() {
  local repo="$1"
  local message="$2"
  git -C "$repo" add -A
  git -C "$repo" commit --quiet -m "$message"
}

run_scan() {
  local repo="$1"
  local event_name="$2"
  local base_sha="$3"
  local log="$4"
  rm -f "$repo/gitleaks.sarif"
  if (
    cd "$repo"
    PATH="$gitleaks_dir:$PATH" \
      GITHUB_EVENT_NAME="$event_name" \
      BASE_SHA="$base_sha" \
      BASE_REF=dev \
      BEFORE_SHA="$base_sha" \
      DEFAULT_BRANCH=dev \
      "$bash_runner" "$scan_script"
  ) >"$log" 2>&1; then
    printf '0'
  else
    printf '%s' "$?"
  fi
}

report_result_count() {
  local report="$1"
  if [ ! -f "$report" ]; then
    printf '0'
    return
  fi
  jq '[.runs[]?.results[]?] | length' "$report"
}

credential_remains_in_commit() {
  local repo="$1"
  local commit="$2"
  local path="$3"
  local placeholder_file="$4"
  local placeholder
  placeholder="$(<"$placeholder_file")"
  git -C "$repo" grep -q -F -e "$placeholder" "$commit" -- "$path"
}

collect_fingerprints() {
  local repo="$1"
  local base_sha="$2"
  local report="$3"
  local config_args=()
  local status=0
  if [ -f "$repo/.gitleaks.toml" ]; then
    config_args=(--config .gitleaks.toml)
  fi
  # Exit 1 is the scanner reporting a finding. The fingerprint is in the report.
  if (
    cd "$repo"
    PATH="$gitleaks_dir:$PATH" \
      "$gitleaks_dir/gitleaks" git --log-opts="${base_sha}..HEAD" . \
      --redact ${config_args[@]+"${config_args[@]}"} \
      --report-format json --report-path "$report" --exit-code 1 --no-banner
  ) >"$fixture_root/fingerprint.log" 2>&1; then
    status=0
  else
    status=$?
  fi
  [ "$status" -eq 1 ] && [ -s "$report" ]
}

assert_scan_blocks() {
  local name="$1"
  local repo="$2"
  local event_name="$3"
  local base_sha="$4"
  local secret_commit="$5"
  local placeholder_file="$6"
  local log="$fixture_root/scan.log"
  local status
  local results

  status="$(run_scan "$repo" "$event_name" "$base_sha" "$log")"
  results="$(report_result_count "$repo/gitleaks.sarif")"
  if [ "$status" -eq 0 ] || [ "$results" -lt 1 ]; then
    fail "$name: secret scan reported a clean result (exit ${status}, results ${results})"
    return
  fi
  if ! credential_remains_in_commit "$repo" "$secret_commit" introduced.txt "$placeholder_file"; then
    fail "$name: introduced credential is no longer stored in git"
    return
  fi
  pass "$name"
}

run_case() {
  local event_name="$1"
  local rules="$2"
  local fingerprint_kind="$3"
  local label="$4"
  local repo="$fixture_root/repo-${event_name}-${rules}-${fingerprint_kind}"
  local placeholder_file="$fixture_root/placeholder-${event_name}-${rules}-${fingerprint_kind}.txt"
  local fingerprint_report="$fixture_root/fingerprints-${event_name}-${rules}-${fingerprint_kind}.json"
  local base_sha
  local secret_commit
  local fingerprint

  rm -rf "$repo"
  init_repo "$repo"
  if [ "$rules" = "config" ]; then
    write_scenario_config "$repo"
    printf 'SCENARIO_FINDING_NEWVALUE00000000\n' > "$placeholder_file"
  else
    write_obvious_placeholder "$placeholder_file"
  fi
  commit_all "$repo" baseline
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  cp "$placeholder_file" "$repo/introduced.txt"
  commit_all "$repo" "introduce credential"
  secret_commit="$(git -C "$repo" rev-parse HEAD)"

  assert_scan_blocks \
    "${label}: a new credential blocks the scan before any ignore file exists" \
    "$repo" "$event_name" "$base_sha" "$secret_commit" "$placeholder_file"

  if ! collect_fingerprints "$repo" "$base_sha" "$fingerprint_report"; then
    fail "${label}: could not read the finding fingerprint"
    return
  fi
  if [ "$(jq 'length' "$fingerprint_report")" -lt 1 ]; then
    fail "${label}: local scan produced no fingerprint to place in the ignore file"
    return
  fi

  if [ "$fingerprint_kind" = "global" ]; then
    fingerprint="$(jq -r '.[0] | "\(.File):\(.RuleID):\(.StartLine)"' "$fingerprint_report")"
  else
    fingerprint="$(jq -r '.[0].Fingerprint' "$fingerprint_report")"
  fi
  if [ -z "$fingerprint" ] || [ "$fingerprint" = "null" ]; then
    fail "${label}: fingerprint was empty"
    return
  fi
  printf '%s\n' "$fingerprint" > "$repo/.gitleaksignore"
  rm -f "$repo/gitleaks.sarif"
  commit_all "$repo" "add ignore fingerprints"

  assert_scan_blocks \
    "${label}: ignore-file fingerprints still leave the credential blocking the scan" \
    "$repo" "$event_name" "$base_sha" "$secret_commit" "$placeholder_file"
}

run_case pull_request config commit "pull request with repository config"
run_case pull_request config global "pull request with a global fingerprint"
run_case pull_request default commit "pull request with default rules"
run_case merge_group config commit "merge group"
run_case push config commit "push"
run_case schedule config commit "scheduled full scan"

printf '\n結果: %d PASS / %d FAIL\n' "$passes" "$failures"
if ((failures > 0)); then
  exit 1
fi
