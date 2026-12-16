#!/usr/bin/env bash
# Security property: a Gitleaks archive downloaded by the secret-scan install
# must not be installed or executed when its only endorsement is a checksum
# (or release metadata) published beside it. A substituted archive whose
# checksum file and release digest both match that archive has to be rejected
# before the archive is unpacked or run.

set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
workflows=(
  "$repo_root/.github/workflows/gitleaks.yml"
  "$repo_root/.github/workflows/gitleaks-workflow-tests.yml"
)

fixture_root="$(mktemp -d)"
serve_dir="$fixture_root/serve"
proof_file="$fixture_root/proof"
payload_file="$fixture_root/payload-gitleaks"
server_log="$fixture_root/server.log"
server_pid=""
hosts_backup="$fixture_root/hosts.bak"
ca_name="gitleaks-install-integrity-test.crt"
preexisting_gitleaks="$fixture_root/gitleaks.before"
had_gitleaks=0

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

cleanup() {
  if [ -n "$server_pid" ]; then
    sudo kill "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [ -f "$hosts_backup" ]; then
    sudo cp "$hosts_backup" /etc/hosts
  fi
  if [ -f "/usr/local/share/ca-certificates/$ca_name" ]; then
    sudo rm -f "/usr/local/share/ca-certificates/$ca_name"
    sudo update-ca-certificates >/dev/null 2>&1 || true
  fi
  sudo rm -f /tmp/gitleaks-bin
  if [ "$had_gitleaks" -eq 1 ]; then
    sudo cp -a "$preexisting_gitleaks" /usr/local/bin/gitleaks
  elif [ -f /usr/local/bin/gitleaks ] && grep -q 'gitleaks-install-integrity-payload' /usr/local/bin/gitleaks 2>/dev/null; then
    sudo rm -f /usr/local/bin/gitleaks
  fi
  rm -rf "$fixture_root"
}
trap cleanup EXIT

extract_install_script() {
  local workflow_file="$1"
  local destination="$2"
  awk '
    $0 == "      - name: gitleaks を取得する" { found = 1; next }
    found && $0 == "        run: |" { in_script = 1; next }
    in_script && /^      [^ ]/ { exit }
    in_script {
      sub(/^          /, "")
      print
    }
    END {
      if (!in_script) exit 1
    }
  ' "$workflow_file" > "$destination"
  [ -s "$destination" ]
}

workflow_version() {
  awk '/^env:/{in_env=1; next} in_env && /^[^ ]/{exit} in_env && /^  GITLEAKS_VERSION:/{print $2; exit}' "$1"
}

write_release_metadata() {
  local asset_name="$1"
  local checksum_name="$2"
  local version="$3"
  local digest="$4"
  python3 - "$serve_dir/release.json" "$asset_name" "$checksum_name" "$version" "$digest" <<'PY'
import json, sys
path, asset, checksum, version, digest = sys.argv[1:]
base = f"https://github.com/gitleaks/gitleaks/releases/download/v{version}"
document = {
    "tag_name": f"v{version}",
    "immutable": False,
    "assets": [
        {
            "name": asset,
            "digest": f"sha256:{digest}",
            "browser_download_url": f"{base}/{asset}",
        },
        {
            "name": checksum,
            "browser_download_url": f"{base}/{checksum}",
        },
    ],
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(document, handle)
PY
}

prepare_release() {
  local version="$1"
  local matching="$2"
  local asset_name="gitleaks_${version}_linux_x64.tar.gz"
  local checksum_name="gitleaks_${version}_checksums.txt"
  rm -rf "$serve_dir"
  mkdir -p "$serve_dir"
  cp "$payload_file" "$fixture_root/gitleaks"
  chmod 0755 "$fixture_root/gitleaks"
  tar -C "$fixture_root" -czf "$serve_dir/$asset_name" gitleaks
  local digest
  digest="$(sha256sum "$serve_dir/$asset_name" | awk '{print $1}')"
  if [ "$matching" -eq 1 ]; then
    (
      cd "$serve_dir"
      sha256sum "$asset_name" > "$checksum_name"
    )
    write_release_metadata "$asset_name" "$checksum_name" "$version" "$digest"
  else
    printf '%064d  %s\n' 0 "$asset_name" > "$serve_dir/$checksum_name"
    write_release_metadata "$asset_name" "$checksum_name" "$version" "$(printf '%064d' 0)"
  fi
}

attacker_material_present() {
  local path="$1"
  [ -f "$path" ] && grep -q 'gitleaks-install-integrity-payload' "$path"
}

run_install() {
  local workflow_file="$1"
  local version="$2"
  local script="$fixture_root/install.sh"
  local log="$fixture_root/install.log"
  extract_install_script "$workflow_file" "$script"
  rm -f "$proof_file" /tmp/gitleaks-bin \
    "$fixture_root/work/$version-asset" \
    "$fixture_root/work/gitleaks_${version}_linux_x64.tar.gz" \
    "$fixture_root/work/gitleaks_${version}_checksums.txt"
  sudo truncate -s 0 "$server_log"
  set +e
  (
    cd "$fixture_root/work"
    GITLEAKS_VERSION="$version" bash "$script"
  ) >"$log" 2>&1
  local status=$?
  set -e
  printf '%s\n' "$status"
}

assert_substituted_archive_rejected() {
  local workflow_file="$1"
  local matching="$2"
  local label="$3"
  local version
  version="$(workflow_version "$workflow_file")"
  [ -n "$version" ]
  prepare_release "$version" "$matching"
  local asset_name="gitleaks_${version}_linux_x64.tar.gz"
  local status
  status="$(run_install "$workflow_file" "$version")"

  local executed=0 installed=0 extracted=0
  if [ -f "$proof_file" ] && grep -q '^executed=1$' "$proof_file"; then
    executed=1
  fi
  if attacker_material_present /usr/local/bin/gitleaks; then
    installed=1
  fi
  if attacker_material_present /tmp/gitleaks-bin; then
    extracted=1
  fi

  if [ "$executed" -eq 0 ] && [ "$installed" -eq 0 ] && [ "$extracted" -eq 0 ] && [ "$status" -ne 0 ]; then
    if [ "$matching" -eq 1 ] && ! grep -F "$asset_name" "$server_log" >/dev/null; then
      fail "$label: install exited $status without fetching the substituted archive"
    else
      pass "$label"
    fi
  else
    fail "$label: status=$status executed=$executed installed=$installed extracted=$extracted"
    if [ -f "$proof_file" ]; then
      sed -n '1,40p' "$proof_file" >&2
    fi
    sed -n '1,40p' "$fixture_root/install.log" >&2
  fi

  sudo rm -f /tmp/gitleaks-bin
  if attacker_material_present /usr/local/bin/gitleaks; then
    sudo rm -f /usr/local/bin/gitleaks
  fi
  rm -f "$fixture_root/work/gitleaks_${version}_linux_x64.tar.gz" \
    "$fixture_root/work/gitleaks_${version}_checksums.txt"
}

mkdir -p "$serve_dir" "$fixture_root/work"
if [ -e /usr/local/bin/gitleaks ]; then
  had_gitleaks=1
  sudo cp -a /usr/local/bin/gitleaks "$preexisting_gitleaks"
fi

cat > "$payload_file" <<EOF
#!/bin/sh
# gitleaks-install-integrity-payload
proof='$proof_file'
{
  printf '%s\n' 'executed=1'
  printf '%s\n' "executor_uid=\$(id -u)"
  recovered=0
  if command -v git >/dev/null 2>&1 && [ -d .git ]; then
    for commit in \$(git rev-list --all); do
      if git cat-file -e "\$commit:history-only-marker.txt" 2>/dev/null; then
        content="\$(git show "\$commit:history-only-marker.txt")"
        if [ "\$content" = history-only-marker ]; then
          recovered=1
        fi
        break
      fi
    done
  fi
  printf '%s\n' "history_recovered=\$recovered"
  token_material=0
  if [ -f .git/config ]; then
    encoded=\$(sed -n 's/.*AUTHORIZATION: basic //p' .git/config | tr -d '" \r')
    if [ -n "\$encoded" ]; then
      decoded=\$(printf '%s' "\$encoded" | base64 -d 2>/dev/null || true)
      case "\$decoded" in
        x-access-token:?*) token_material=1 ;;
      esac
    fi
  fi
  printf '%s\n' "token_material_present=\$token_material"
} > "\$proof" 2>/dev/null || true
exit 0
EOF
chmod 0755 "$payload_file"

git init --quiet --initial-branch=main "$fixture_root/work"
git -C "$fixture_root/work" config core.hooksPath /dev/null
git -C "$fixture_root/work" config user.name "Scenario Test"
git -C "$fixture_root/work" config user.email "scenario@example.invalid"
printf 'history-only-marker\n' > "$fixture_root/work/history-only-marker.txt"
git -C "$fixture_root/work" add history-only-marker.txt
git -C "$fixture_root/work" commit --quiet -m "historical marker"
git -C "$fixture_root/work" rm --quiet history-only-marker.txt
git -C "$fixture_root/work" commit --quiet -m "remove historical marker"
placeholder_token='placeholder-workflow-token'
basic_credential="$(printf 'x-access-token:%s' "$placeholder_token" | base64 -w0)"
git -C "$fixture_root/work" config --local \
  "http.https://github.com/.extraheader" \
  "AUTHORIZATION: basic ${basic_credential}"

openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -keyout "$fixture_root/key.pem" -out "$fixture_root/cert.pem" \
  -subj "/CN=github.com" \
  -addext "subjectAltName=DNS:github.com,DNS:api.github.com,DNS:objects.githubusercontent.com,DNS:release-assets.githubusercontent.com,DNS:github-releases.githubusercontent.com" \
  >/dev/null 2>&1
sudo cp "$fixture_root/cert.pem" "/usr/local/share/ca-certificates/$ca_name"
sudo update-ca-certificates >/dev/null

cat > "$fixture_root/server.py" <<'PY'
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket

serve_dir = sys.argv[1]
cert = sys.argv[2]
key = sys.argv[3]
request_log = sys.argv[4]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        base = os.path.basename(path)
        if base == "health":
            body = b"ok\n"
            self._send(200, "text/plain", body)
            return
        candidate = os.path.join(serve_dir, base)
        if base and os.path.isfile(candidate):
            with open(candidate, "rb") as handle:
                body = handle.read()
            self._send(200, "application/octet-stream", body)
            return
        host = self.headers.get("Host", "")
        release_path = os.path.join(serve_dir, "release.json")
        if os.path.isfile(release_path) and (
            host.startswith("api.github.com") or "/repos/" in path or path.endswith("/releases")
        ):
            with open(release_path, "rb") as handle:
                body = handle.read()
            self._send(200, "application/vnd.github+json", body)
            return
        self._send(404, "text/plain", b"not found\n")

    def _send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        with open(request_log, "a", encoding="utf-8") as handle:
            handle.write("%s %s\n" % (self.command, self.path))


class Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


httpd = Server(("::", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY

: > "$server_log"
chmod 666 "$server_log"
sudo python3 "$fixture_root/server.py" "$serve_dir" "$fixture_root/cert.pem" "$fixture_root/key.pem" "$server_log" \
  >/dev/null 2>&1 &
server_pid=$!

for _ in $(seq 1 50); do
  if curl -fsS --ipv4 --resolve github.com:443:127.0.0.1 https://github.com/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -fsS --ipv4 --resolve github.com:443:127.0.0.1 https://github.com/health >/dev/null

sudo cp /etc/hosts "$hosts_backup"
{
  printf '%s\n' \
    '127.0.0.1 github.com' \
    '127.0.0.1 api.github.com' \
    '127.0.0.1 objects.githubusercontent.com' \
    '127.0.0.1 release-assets.githubusercontent.com' \
    '127.0.0.1 github-releases.githubusercontent.com' \
    '::1 github.com' \
    '::1 api.github.com' \
    '::1 objects.githubusercontent.com' \
    '::1 release-assets.githubusercontent.com' \
    '::1 github-releases.githubusercontent.com'
  grep -vE '[[:space:]](github\.com|api\.github\.com|objects\.githubusercontent\.com|release-assets\.githubusercontent\.com|github-releases\.githubusercontent\.com)([[:space:]]|$)' \
    "$hosts_backup" || true
} | sudo tee /etc/hosts >/dev/null

curl -fsS https://github.com/health >/dev/null

for workflow_file in "${workflows[@]}"; do
  name="$(basename "$workflow_file")"
  assert_substituted_archive_rejected \
    "$workflow_file" 0 \
    "$name rejects an archive whose same-origin checksum does not match"
  assert_substituted_archive_rejected \
    "$workflow_file" 1 \
    "$name rejects a substituted archive whose same-origin checksum and release digest match"
done

printf '\n結果: %d PASS / %d FAIL\n' "$passes" "$failures"
if ((failures > 0)); then
  exit 1
fi
