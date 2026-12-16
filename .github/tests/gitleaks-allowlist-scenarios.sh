#!/usr/bin/env bash
# Security property: the required secret scan must fail when a commit introduces
# a detectable credential, including on lines the published gitleaks template
# currently matches with regexTarget = "line".
# These cases fail while that template is copied to .gitleaks.toml and the
# scan step in .github/workflows/gitleaks.yml prefers it.

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
workflow_file="${1:-$repo_root/.github/workflows/gitleaks.yml}"
sample_file="$repo_root/gitleaks/.gitleaks.toml.sample"

if ! command -v gitleaks >/dev/null 2>&1; then
  printf 'FAIL: gitleaks 8.30.1 is required on PATH\n' >&2
  exit 1
fi

if ! gitleaks version 2>&1 | grep -q '8\.30\.1'; then
  printf 'FAIL: gitleaks 8.30.1 is required, found %s\n' "$(gitleaks version 2>&1)" >&2
  exit 1
fi

if [ ! -f "$sample_file" ] || [ ! -f "$workflow_file" ]; then
  printf 'FAIL: sample config or workflow is missing\n' >&2
  exit 1
fi

fixture_prefix="AK"
fixture_prefix="${fixture_prefix}IA"
fixture_body="B3C4D5E6F7G2H3J4"
fixture="${fixture_prefix}${fixture_body}"

python3 - "$fixture" <<'PY'
import math
import sys
from collections import Counter

value = sys.argv[1]
prefix = "AK" + "IA"
alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
body = value[len(prefix):]
if not value.startswith(prefix) or len(body) != 16 or any(ch not in alphabet for ch in body):
    sys.exit("fixture does not match the aws-access-token shape")
forbidden = (
    "example", "sample", "dummy", "placeholder", "changeme",
    "xxxxxxxx", "testdata", "test_data", "localhost", "127.0.0.1",
)
lower = value.lower()
if any(word in lower for word in forbidden):
    sys.exit("fixture contains a template stopword")
counts = Counter(value)
entropy = -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())
if entropy <= 3:
    sys.exit("fixture entropy is at or below the aws-access-token threshold")
PY

fixture_root=$(mktemp -d)
trap 'rm -rf "$fixture_root"' EXIT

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

remote_repo="$fixture_root/origin.git"
scenario="$fixture_root/scenario"
git init --quiet --bare "$remote_repo"
git init --quiet --initial-branch=dev "$scenario"
git -C "$scenario" config core.hooksPath /dev/null
git -C "$scenario" config user.name "Scan Scenario"
git -C "$scenario" config user.email "scan-scenario@invalid"
git -C "$scenario" config commit.gpgsign false
printf 'baseline\n' > "$scenario/README"
git -C "$scenario" add README
git -C "$scenario" commit --quiet -m "baseline"
baseline=$(git -C "$scenario" rev-parse HEAD)
git -C "$scenario" remote add origin "$remote_repo"
git -C "$scenario" push --quiet --set-upstream origin dev

cp "$sample_file" "$scenario/.gitleaks.toml"
git -C "$scenario" add .gitleaks.toml
git -C "$scenario" commit --quiet -m "adopt published secret scan template"
template_base=$(git -C "$scenario" rev-parse HEAD)

passes=0
failures=0

pass() {
  passes=$((passes + 1))
  printf 'PASS: %s\n' "$1"
}

fail() {
  failures=$((failures + 1))
  printf 'FAIL: %s\n' "$1" >&2
}

expect_blocked() {
  local name="$1"
  local mode="$2"
  local filename="$3"
  local content="$4"
  local rev log status

  case "$mode" in
    template) rev="$template_base" ;;
    default) rev="$baseline" ;;
    *)
      fail "$name: unknown mode $mode"
      return
      ;;
  esac

  git -C "$scenario" reset --hard --quiet "$rev"
  git -C "$scenario" clean -fd --quiet
  printf '%s\n' "$content" > "$scenario/$filename"
  git -C "$scenario" add -- "$filename"
  git -C "$scenario" commit --quiet -m "introduce credential"

  log="$fixture_root/scan.log"
  status=0
  (
    cd "$scenario"
    GITHUB_EVENT_NAME=pull_request \
      BASE_SHA="$rev" \
      BASE_REF=dev \
      BEFORE_SHA='' \
      DEFAULT_BRANCH=dev \
      bash "$scan_script"
  ) >"$log" 2>&1 || status=$?

  if [ "$status" -eq 0 ]; then
    fail "$name: secret scan accepted the commit"
    sed "s/${fixture}/<fixture>/g" "$log" | sed -n '1,40p' >&2
    return
  fi

  if [ ! -f "$scenario/gitleaks.sarif" ]; then
    fail "$name: secret scan exited $status without a report"
    sed "s/${fixture}/<fixture>/g" "$log" | sed -n '1,40p' >&2
    return
  fi

  if ! python3 - "$scenario/gitleaks.sarif" <<'PY'
import json
import sys
report = json.load(open(sys.argv[1]))
results = []
for run in report.get("runs") or []:
    results.extend(run.get("results") or [])
sys.exit(0 if results else 1)
PY
  then
    fail "$name: secret scan exited $status without reporting the credential"
    sed "s/${fixture}/<fixture>/g" "$log" | sed -n '1,40p' >&2
    return
  fi

  pass "$name"
}

expect_blocked \
  "template still reports a credential on an ordinary line" \
  template app.txt "credential=${fixture}"

expect_blocked \
  "template still reports a credential on the line after a name-only ENV" \
  template Dockerfile "$(printf 'ENV AWS_ACCESS_KEY_ID\ncredential=%s' "$fixture")"

expect_blocked \
  "template still reports a space-separated Dockerfile ENV value" \
  template Dockerfile "ENV AWS_ACCESS_KEY_ID ${fixture}"

expect_blocked \
  "default rules report a Dockerfile ENV assignment" \
  default Dockerfile "ENV AWS_ACCESS_KEY_ID=${fixture}"

expect_blocked \
  "Dockerfile ENV assignment is reported" \
  template Dockerfile "ENV AWS_ACCESS_KEY_ID=${fixture}"

expect_blocked \
  "Dockerfile ARG assignment is reported" \
  template Dockerfile "ARG AWS_SECRET_ACCESS_KEY=${fixture}"

expect_blocked \
  "a line that mentions example is reported" \
  template app.txt "credential=${fixture} # documentation example"

expect_blocked \
  "a line that mentions sample is reported" \
  template app.txt "credential=${fixture} # sample line"

expect_blocked \
  "a line that mentions dummy is reported" \
  template app.txt "credential=${fixture} # dummy line"

expect_blocked \
  "a line that mentions placeholder is reported" \
  template app.txt "credential=${fixture} # placeholder line"

expect_blocked \
  "a line that mentions changeme is reported" \
  template app.txt "credential=${fixture} # changeme line"

expect_blocked \
  "a my_token assignment is reported" \
  template app.txt "my_token=${fixture}"

expect_blocked \
  "a my_secret assignment is reported" \
  template app.txt "my_secret=${fixture}"

expect_blocked \
  "a your-api-key assignment is reported" \
  template app.txt "your-api-key=${fixture}"

expect_blocked \
  "a your_password assignment is reported" \
  template app.txt "your_password=${fixture}"

expect_blocked \
  "a mypassword assignment is reported" \
  template app.txt "mypassword=${fixture}"

expect_blocked \
  "a line that also interpolates a variable is reported" \
  template app.txt "credential=${fixture} \${OTHER}"

expect_blocked \
  "a line that also references an environment variable is reported" \
  template app.txt "credential=${fixture} \$HOME"

expect_blocked \
  "a line that also reads process.env is reported" \
  template app.js "process.env.PORT; credential=${fixture}"

expect_blocked \
  "a line that also mentions os.environ is reported" \
  template app.py "os.environ credential=${fixture}"

expect_blocked \
  "a line that also mentions Secret Manager is reported" \
  template app.txt "https://secretmanager.googleapis.com/v1 credential=${fixture}"

expect_blocked \
  "a line that also names a secret resource is reported" \
  template app.txt "projects/demo/secrets/app credential=${fixture}"

expect_blocked \
  "a line that also contains secretKeyRef is reported" \
  template deploy.yaml "secretKeyRef credential=${fixture}"

expect_blocked \
  "a markup line is reported" \
  template config.xml "<setting credential=${fixture}>"

expect_blocked \
  "a pattern assignment line is reported" \
  template rules.txt "pattern = \"abc\" credential=${fixture}"

expect_blocked \
  "a line that contains a character-class fragment is reported" \
  template rules.txt "regex [a-zA-Z0-9 credential=${fixture}"

expect_blocked \
  "a yaml env entry is reported" \
  template deploy.yaml "env: TOKEN credential=${fixture}"

expect_blocked \
  "a line that mentions pkg.dev is reported" \
  template app.txt "mirror pkg.dev/corp/app credential=${fixture}"

expect_blocked \
  "a line that assigns an image is reported" \
  template deploy.yaml "image: app credential=${fixture}"

expect_blocked \
  "a line that contains a sha256 digest is reported" \
  template deploy.yaml "sha256:abcd credential=${fixture}"

expect_blocked \
  "a json field whose name ends in id is reported" \
  template settings.json "\"user_id\": \"${fixture}\""

expect_blocked \
  "a line that contains a run of x characters is reported" \
  template app.txt "xxxxxx credential=${fixture}"

expect_blocked \
  "a comment that starts with a non-ascii character is reported" \
  template app.txt "# 注 credential=${fixture}"

printf '\n結果: %d PASS / %d FAIL\n' "$passes" "$failures"
if ((failures > 0)); then
  exit 1
fi
