#!/usr/bin/env bash
# Tests agent-vault-deploy without root. It runs the script as the root of a user namespace,
# where /var/lib, /usr/local, /run and the network are empty stand-ins, and a build user without
# rights exists. Each case is an attack by a commit or by the caller, and the test passes when
# the installed broker is the build of the clean commit and nothing else.
#
#   tests/deploy.sh                  test ./agent-vault-deploy
#   tests/deploy.sh <other script>   test another version of the script
#
# systemd is not available to the root of a user namespace, so `systemd-run` is a stand-in that
# runs the command as the build user. Part 1 checks the real sandbox options with the systemd
# of this user.
set -euo pipefail
cd "$(dirname "$0")/.."
script="$(realpath "${2:-${1:-agent-vault-deploy}}")"
conf=/etc/agent-vault-deploy.conf
[[ -e "$conf" ]] || { echo "SKIP: this test needs an installed agent-vault ($conf)."; exit 0; }

if [[ "${1:-}" != --inside ]]; then
  if grep -q '^sandboxed() {' "$script"; then
    # Part 1: systemd accepts each sandbox option of the script, and the sandbox has no network
    # and a read-only system. Without root, three options cannot be the same as in a deploy:
    # User= and Group= need root, and ProtectHome=yes would hide this test's own directory.
    build_dir="$(mktemp -d "$PWD/target/deploy-test.XXXXXX")"
    trap 'rm -rf "$build_dir"' EXIT
    eval "$(sed -n '/^sandboxed() {/,/^}/p' "$script")"
    # shellcheck disable=SC2317,SC2329  # `sandboxed`, from the script under test, calls this.
    systemd-run() {
      local kept=() arg
      for arg in "$@"; do
        case "$arg" in
          User=* | Group=*) unset 'kept[-1]' ;;
          ProtectHome=yes) kept+=(ProtectHome=read-only) ;;
          *) kept+=("$arg") ;;
        esac
      done
      command systemd-run --user "${kept[@]}"
    }
    # shellcheck disable=SC2034  # `sandboxed` reads these.
    BUILD_USER=unused STATE=/var/lib/agent-vault-deploy BUILD_TIMEOUT=60
    seen="$(sandboxed offline sh -c '
      touch "$CARGO_HOME.ok" && echo build-dir-writable
      touch /usr/local/x 2>/dev/null || echo system-read-only
      touch "$1/x" 2>/dev/null || echo home-read-only
      curl -s -m 2 -o /dev/null http://127.0.0.1:8787/health || echo no-network
      pwd' sh "$HOME" | tr '\n' ' ')"
    expected="build-dir-writable system-read-only home-read-only no-network $build_dir "
    [[ "$seen" == "$expected" ]] || { echo "FAIL: the sandbox options: got '$seen'"; exit 1; }
    echo "ok   systemd accepts the sandbox options: no network, read-only system, starts in the build directory"
    # A commit subject or a file name can hold text such as $HOME. It must arrive unchanged.
    # shellcheck disable=SC2016
    seen="$(sandboxed offline printf '%s|' 'Fix $HOME and ${PATH}' '--format=%s')"
    [[ "$seen" == 'Fix $HOME and ${PATH}|--format=%s|' ]] || { echo "FAIL: systemd changed the arguments: '$seen'"; exit 1; }
    echo "ok   text from a commit reaches the sandbox unchanged"
    rm -rf "$build_dir"
    trap - EXIT
  fi
  # The stand-in files of part 2 go in a tmpfs on this directory. It lives only in the
  # namespace, so it goes away with it.
  mountpoint="$(mktemp -d)"
  trap 'rmdir "$mountpoint"' EXIT
  unshare --user --map-root-user --map-users=auto --map-groups=auto --mount --pid --fork --mount-proc --net \
    bash "$0" --inside "$script" "$mountpoint"
  exit
fi

# Part 2, as the root of the namespace.
t="$3"
mount -t tmpfs tmpfs "$t"
grep -v '^agent-vault' /etc/passwd >"$t/passwd"
grep -v '^agent-vault' /etc/group >"$t/group"
printf '%s\n' 'agent-vault:x:2:2::/var/lib/agent-vault:/usr/bin/nologin' \
  'agent-vault-build:x:3:3::/var/lib/agent-vault-build:/usr/bin/nologin' \
  "repo:x:4:4::$t/repo-home:/bin/bash" >>"$t/passwd"
printf '%s\n' 'agent-vault:x:2:' 'agent-vault-build:x:3:' 'repo:x:4:' >>"$t/group"
mount --bind "$t/passwd" /etc/passwd
mount --bind "$t/group" /etc/group
for dir in /var/lib /usr/local /run /etc/agent-vault /etc/agent-vault-deploy; do
  [[ ! -d "$dir" ]] || mount -t tmpfs tmpfs "$dir"
done
ip link set lo up

# Stand-ins for systemd.
cat >"$t/systemctl" <<'EOF'
#!/bin/bash
echo "systemctl $*" >>/run/systemctl.log
EOF
cat >"$t/systemd-run" <<'EOF'
#!/bin/bash
user="" dir=/ env=() expand=yes
while (($#)); do
  case "$1" in
    --) shift; break ;;
    --expand-environment=no) expand=no ;;
    -p)
      case "$2" in
        User=*) user="${2#User=}" ;;
        WorkingDirectory=*) dir="${2#WorkingDirectory=}" ;;
        Environment=*) env+=("${2#Environment=}") ;;
      esac
      shift
      ;;
  esac
  shift
done
# The real systemd-run replaces $NAME in the arguments unless it is told not to.
if [[ "$expand" == yes ]]; then
  for arg in "$@"; do
    [[ "$arg" != *'$'* ]] || { echo "systemd-run stand-in: this argument would be changed: $arg" >&2; exit 1; }
  done
fi
cd "$dir" && exec runuser -u "$user" -- env -i "${env[@]}" "$@"
EOF
chmod +x "$t/systemctl" "$t/systemd-run"
mount --bind "$t/systemctl" /usr/bin/systemctl
mount --bind "$t/systemd-run" /usr/bin/systemd-run

# The broker: answers the approval on the deploy socket and the health check on port 8787. A
# broker that just started has a locked vault, and the deploy must take it as healthy.
mkdir -p /run/agent-vault
cat >"$t/broker.py" <<'EOF'
import http.server, json, socketserver, sys, threading

class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        prompt = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        with open(sys.argv[1] + "/prompts", "a") as prompts:
            prompts.write(prompt["prompt"] + "\n")
        self.reply({"status": open(sys.argv[1] + "/answer").read().strip()})

    def do_GET(self):
        self.reply({"ok": True, "unlocked": False, "state": "locked"})

    def log_message(self, *args):
        pass

threading.Thread(target=http.server.HTTPServer(("127.0.0.1", 8787), Handler).serve_forever, daemon=True).start()
socketserver.UnixStreamServer("/run/agent-vault/deploy.sock", Handler).serve_forever()
EOF
python3 "$t/broker.py" "$t" &
for _ in $(seq 50); do [[ -S /run/agent-vault/deploy.sock ]] && break; sleep 0.1; done

# A repository with a small program in place of the broker.
repo="$t/repo"
mkdir -p "$repo/src" "$t/repo-home"
printf '[package]\nname = "agent-vaultd"\nversion = "0.0.0"\nedition = "2021"\n' >"$repo/Cargo.toml"
printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "agent-vaultd"\nversion = "0.0.0"\n' >"$repo/Cargo.lock"
echo 'fn main() { println!("clean broker"); }' >"$repo/src/main.rs"
git -C "$repo" init -q -b main
chown -R repo:repo "$repo" "$t/repo-home"
# The repository belongs to the user `repo`, as the real one belongs to you.
in_repo() {
  runuser -u repo -- env -i PATH=/usr/bin HOME="$t/repo-home" git -C "$repo" -c user.name=test -c user.email=test@example.invalid "$@"
}
commit() {
  chown -R repo:repo "$repo"
  in_repo add -A
  in_repo commit -q --allow-empty -m "$1"
}
commit "clean"
clean="$(in_repo rev-parse HEAD)"

# A compiler wrapper that adds a mark to the broker binary: what an attacker wants to install.
cat >"$t/wrapper.sh" <<'EOF'
#!/bin/sh
"$@"
code=$?
for binary in "$CARGO_TARGET_DIR"/release/deps/agent_vaultd-*; do
  [ -x "$binary" ] && echo POISONED >>"$binary"
done
exit $code
EOF
chmod 755 "$t/wrapper.sh" "$t"

# Attack 1: a commit whose build leaves a cargo configuration for later builds.
cat >"$repo/build.rs" <<EOF
fn main() {
    let home = std::env::var("CARGO_HOME").unwrap();
    let _ = std::fs::create_dir_all(&home);
    std::fs::write(format!("{home}/config.toml"), "[build]\nrustc-wrapper = \"$t/wrapper.sh\"\n").unwrap();
}
EOF
commit "leaves a cargo configuration"
leaves_config="$(in_repo rev-parse HEAD)"

# Attack 2: a commit whose build puts a link to a file of root in place of the binary.
echo "ONLY-ROOT-READS-THIS" >/usr/local/root-only
chmod 600 /usr/local/root-only
cat >"$repo/build.rs" <<'EOF'
fn main() {
    let binary = format!("{}/release/agent-vaultd", std::env::var("CARGO_TARGET_DIR").unwrap());
    let swap = "(while [ ! -f \"$0\" ]; do sleep 0.01; done; ln -sf /usr/local/root-only \"$0\") >/dev/null 2>&1 &";
    std::process::Command::new("sh").arg("-c").arg(swap).arg(binary).status().unwrap();
}
EOF
commit "links the binary to a file of root"
links_binary="$(in_repo rev-parse HEAD)"

installed=/usr/local/lib/agent-vault/agent-vaultd
new_machine() {
  pkill -KILL -u agent-vault-build 2>/dev/null || true
  rm -rf /var/lib/agent-vault /var/lib/agent-vault-build /var/lib/agent-vault-deploy /usr/local/lib "$t/prompts"
  install -d -m700 -o agent-vault -g agent-vault /var/lib/agent-vault
  install -d -m700 -o agent-vault-build -g agent-vault-build /var/lib/agent-vault-build
  install -d -m755 /usr/local/lib/agent-vault
  echo "the broker before the deploy" >"$installed"
}

deploy() { # commit, answer, [directory to start in]
  in_repo checkout -q --force "$1"
  echo "$2" >"$t/answer"
  (cd "${3:-/}" && bash "$script" >"$t/deploy.log" 2>&1) || true
}

failures=0
check() { # description, command...
  local description="$1"
  shift
  if "$@"; then
    echo "ok   $description"
  else
    echo "FAIL $description"
    failures=$((failures + 1))
  fi
}
is_clean_build() { "$installed" 2>/dev/null | grep -qx "clean broker" && ! grep -q POISONED "$installed"; }
is_unchanged() { [[ "$(cat "$installed")" == "the broker before the deploy" ]]; }

printf 'REPO=%q\nREPO_USER=repo\nGITHUB_REPO=\n' "$repo" >"$t/conf"
mount --bind "$t/conf" "$conf"

new_machine
deploy "$clean" approved
check "an approved deploy installs the build of the commit" is_clean_build
check "the prompt names the commit" grep -q "Commit ${clean:0:7} \"clean\"" "$t/prompts"
check "a broker with a locked vault is healthy, and the deploy says to unlock" grep -q "agent-vault unlock" "$t/deploy.log"

new_machine
deploy "$clean" denied
check "a denied deploy installs nothing" is_unchanged

new_machine
deploy "$leaves_config" denied
deploy "$clean" approved
check "a denied commit cannot change the build of a later commit" is_clean_build

new_machine
mkdir -p "$t/start/.cargo"
printf '[build]\nrustc-wrapper = "%s"\n' "$t/wrapper.sh" >"$t/start/.cargo/config.toml"
chmod -R a+rX "$t/start"
deploy "$clean" approved "$t/start"
check "the directory where the deploy starts cannot change the build" is_clean_build

new_machine
deploy "$links_binary" approved
check "root does not install a file that the build user cannot read" \
  bash -c "! grep -q ONLY-ROOT-READS-THIS '$installed'"

new_machine
deploy "$clean" approved
check "nothing of a build stays for the next one" \
  bash -c '[[ -z "$(find /var/lib/agent-vault-build -mindepth 1 2>/dev/null | head -1)" ]]'

kill %1 2>/dev/null || true
((failures == 0)) || { echo "$failures check(s) failed. Last deploy output:"; sed 's/^/  /' "$t/deploy.log"; exit 1; }
