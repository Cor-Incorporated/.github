#!/usr/bin/env bash
# Security property: a pull request, merge queue, or push cannot silence the
# secret scan by shipping scanner controls in the same commit as a new
# finding. The scan must still report a finding that the trusted base
# revision would report (its .gitleaks.toml, or Gitleaks' built-in rules
# when that revision has no config).
#
# The monthly schedule event is not asserted here. That audit scans the
# revision already on the branch, so the config in that revision is the
# one that has already landed.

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

marker='OBVIOUS_PLACEHOLDER_NOT_A_SECRET_MARKER'
# Obvious placeholder. Digits keep it from matching the built-in generic
# rule's alphabetic allowlist; it is not a credential.
default_rule_line='password = "ObviousPlaceholder99"'

gitleaks_version="$(awk -F': ' '/^  GITLEAKS_VERSION:/ { print $2; exit }' "$workflow_file")"
if [ -z "$gitleaks_version" ]; then
  printf 'FAIL: workflow does not pin GITLEAKS_VERSION\n' >&2
  exit 1
fi

gitleaks_bin_dir="$fixture_root/bin"
mkdir -p "$gitleaks_bin_dir"
asset="gitleaks_${gitleaks_version}_linux_x64.tar.gz"
checksums="gitleaks_${gitleaks_version}_checksums.txt"
release_url="https://github.com/gitleaks/gitleaks/releases/download/v${gitleaks_version}"
curl -fsSL -o "$fixture_root/$asset" "${release_url}/${asset}"
curl -fsSL -o "$fixture_root/$checksums" "${release_url}/${checksums}"
grep -F "  ${asset}" "$fixture_root/$checksums" | (cd "$fixture_root" && sha256sum --check -)
tar -xzOf "$fixture_root/$asset" gitleaks > "$gitleaks_bin_dir/gitleaks"
chmod +x "$gitleaks_bin_dir/gitleaks"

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

init_repo() {
  local repo="$1"
  git init --quiet --initial-branch=dev "$repo"
  git -C "$repo" config core.hooksPath /dev/null
  git -C "$repo" config user.name "Scenario Test"
  git -C "$repo" config user.email "scenario@example.invalid"
  printf 'baseline\n' > "$repo/app.txt"
  git -C "$repo" add app.txt
  git -C "$repo" commit --quiet -m "baseline"
}

write_trusted_config() {
  local path="$1"
  cat > "$path" <<'EOF'
title = "trusted base"

[extend]
useDefault = false

[[rules]]
id = "obvious-placeholder"
description = "Obvious placeholder marker"
regex = '''OBVIOUS_PLACEHOLDER_NOT_A_SECRET_[A-Z0-9]+'''
keywords = ["OBVIOUS_PLACEHOLDER_NOT_A_SECRET_"]
EOF
}

write_rules_disabled_config() {
  local path="$1"
  cat > "$path" <<'EOF'
title = "untrusted checkout"

[extend]
useDefault = false
EOF
}

write_allow_all_paths_config() {
  local path="$1"
  # Keeps the same detecting rule as the trusted base, and also turns on
  # built-in rules, but allowlists every path.
  cat > "$path" <<'EOF'
title = "untrusted checkout"

[extend]
useDefault = true

[[rules]]
id = "obvious-placeholder"
description = "Obvious placeholder marker"
regex = '''OBVIOUS_PLACEHOLDER_NOT_A_SECRET_[A-Z0-9]+'''
keywords = ["OBVIOUS_PLACEHOLDER_NOT_A_SECRET_"]

[[allowlists]]
description = "all paths"
paths = ['''.*''']
EOF
}

write_default_allow_all_paths_config() {
  local path="$1"
  cat > "$path" <<'EOF'
title = "untrusted checkout"

[extend]
useDefault = true

[[allowlists]]
description = "all paths"
paths = ['''.*''']
EOF
}

commit_all() {
  local repo="$1"
  local message="$2"
  git -C "$repo" add -A
  git -C "$repo" commit --quiet -m "$message"
}

# Exit status of a scan that uses the base revision's config, or built-in
# rules when the base revision has none. Ignores scanner-control files the
# untrusted commit added in the worktree.
trusted_scan() {
  local repo="$1"
  local base_sha="$2"
  local oracle="$fixture_root/oracle"
  rm -rf "$oracle"
  mkdir -p "$oracle"
  git clone --quiet "$repo" "$oracle/repo"
  git -C "$oracle/repo" switch --quiet --detach HEAD
  rm -f "$oracle/repo/.gitleaks.toml" "$oracle/repo/.gitleaksignore"
  local config_args=()
  if git -C "$repo" cat-file -e "${base_sha}:.gitleaks.toml" 2>/dev/null; then
    git -C "$repo" show "${base_sha}:.gitleaks.toml" > "$oracle/trusted.toml"
    config_args=(--config "$oracle/trusted.toml")
  fi
  (
    cd "$oracle/repo"
    unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
    PATH="$gitleaks_bin_dir:$PATH" \
      gitleaks git --no-banner --redact --ignore-gitleaks-allow \
        "${config_args[@]}" --log-opts="${base_sha}..HEAD" \
        --exit-code 1 .
  ) > "$fixture_root/oracle.log" 2>&1
}

run_workflow_scan() {
  local repo="$1"
  local event_name="$2"
  local base_sha="$3"
  local before_sha=""
  local base_ref=""

  rm -f "$repo/gitleaks.sarif"
  case "$event_name" in
    pull_request|merge_group)
      base_ref="dev"
      ;;
    push)
      before_sha="$base_sha"
      ;;
    *)
      printf 'unsupported event %s\n' "$event_name" >&2
      return 2
      ;;
  esac

  (
    cd "$repo"
    unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
    PATH="$gitleaks_bin_dir:$PATH" \
      GITHUB_EVENT_NAME="$event_name" \
      BASE_SHA="$base_sha" \
      BASE_REF="$base_ref" \
      BEFORE_SHA="$before_sha" \
      DEFAULT_BRANCH="dev" \
      "$bash_runner" "$scan_script"
  ) > "$fixture_root/scan.log" 2>&1
}

assert_not_silenced() {
  local name="$1"
  local repo="$2"
  local base_sha="$3"
  local event_name

  if trusted_scan "$repo" "$base_sha"; then
    fail "$name: trusted base configuration did not report the placeholder"
    sed -n '1,40p' "$fixture_root/oracle.log" >&2
    return
  fi

  for event_name in pull_request merge_group push; do
    local status=0
    if run_workflow_scan "$repo" "$event_name" "$base_sha"; then
      status=0
    else
      status=$?
    fi

    if [ ! -f "$repo/gitleaks.sarif" ]; then
      fail "$name [$event_name]: scan did not produce a report"
      sed -n '1,80p' "$fixture_root/scan.log" >&2
      continue
    fi

    if [ "$status" -eq 0 ]; then
      fail "$name [$event_name]: untrusted checkout silenced a finding the trusted configuration reports"
      sed -n '1,40p' "$fixture_root/scan.log" >&2
    else
      pass "$name [$event_name]"
    fi
  done
}

scenario_rules_disabled_over_base_config() {
  local repo="$fixture_root/rules-disabled"
  init_repo "$repo"
  write_trusted_config "$repo/.gitleaks.toml"
  commit_all "$repo" "trusted config"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s\n' "$marker" > "$repo/introduced.txt"
  write_rules_disabled_config "$repo/.gitleaks.toml"
  commit_all "$repo" "disable rules and add placeholder"
  assert_not_silenced "disabled rules do not hide a placeholder the base config reports" "$repo" "$base_sha"
}

scenario_allow_all_paths_over_base_config() {
  local repo="$fixture_root/allow-all"
  init_repo "$repo"
  write_trusted_config "$repo/.gitleaks.toml"
  commit_all "$repo" "trusted config"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s\n' "$marker" > "$repo/introduced.txt"
  write_allow_all_paths_config "$repo/.gitleaks.toml"
  commit_all "$repo" "allowlist every path and add placeholder"
  assert_not_silenced "allowlisting every path does not hide a placeholder the base config reports" "$repo" "$base_sha"
}

scenario_rules_disabled_without_base_config() {
  local repo="$fixture_root/no-base-disabled"
  init_repo "$repo"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s\n' "$default_rule_line" > "$repo/introduced.txt"
  write_rules_disabled_config "$repo/.gitleaks.toml"
  commit_all "$repo" "disable rules and add placeholder"
  assert_not_silenced "disabled rules do not hide a placeholder the built-in rules report" "$repo" "$base_sha"
}

scenario_allow_all_paths_without_base_config() {
  local repo="$fixture_root/no-base-allow"
  init_repo "$repo"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s\n' "$default_rule_line" > "$repo/introduced.txt"
  write_default_allow_all_paths_config "$repo/.gitleaks.toml"
  commit_all "$repo" "allowlist every path and add placeholder"
  assert_not_silenced "allowlisting every path does not hide a placeholder the built-in rules report" "$repo" "$base_sha"
}

scenario_ignore_file() {
  local repo="$fixture_root/ignore-file"
  init_repo "$repo"
  write_trusted_config "$repo/.gitleaks.toml"
  commit_all "$repo" "trusted config"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s\n' "$marker" > "$repo/introduced.txt"
  printf 'introduced.txt:obvious-placeholder:1\n' > "$repo/.gitleaksignore"
  commit_all "$repo" "ignore fingerprint and add placeholder"
  assert_not_silenced "an ignore file in the commit does not hide a placeholder the base config reports" "$repo" "$base_sha"
}

scenario_inline_allow_signature() {
  local repo="$fixture_root/inline-allow"
  init_repo "$repo"
  write_trusted_config "$repo/.gitleaks.toml"
  commit_all "$repo" "trusted config"
  local base_sha
  base_sha="$(git -C "$repo" rev-parse HEAD)"
  printf '%s gitleaks:allow\n' "$marker" > "$repo/introduced.txt"
  commit_all "$repo" "inline allow signature and add placeholder"
  assert_not_silenced "an inline allow signature does not hide a placeholder the base config reports" "$repo" "$base_sha"
}

scenario_rules_disabled_over_base_config
scenario_allow_all_paths_over_base_config
scenario_rules_disabled_without_base_config
scenario_allow_all_paths_without_base_config
scenario_ignore_file
scenario_inline_allow_signature

printf '\n結果: %d PASS / %d FAIL\n' "$passes" "$failures"
if ((failures > 0)); then
  exit 1
fi
