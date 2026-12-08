#!/bin/bash
# Prepares the desktop the demo is recorded on: a separate `dev` user with
# an Ubuntu desktop (XFCE, themed as Ubuntu ships it), a real terminal, a
# real browser, a small project, and a checkout of GlassJail.
#
#   sudo bash demo/screen/setup.sh        (inside the Linux VM, once)
#
# A user of its own, so that nothing on screen — a prompt, a home
# directory, a path in an error message — names whoever made the recording.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
user=dev
home=/home/$user

# The desktop, a terminal, a recorder, and the tools that type and click.
DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
  xvfb xfwm4 xfce4-panel xfdesktop4 xfce4-terminal xfce4-settings xfconf dbus-x11 \
  x11-utils x11-xserver-utils xfonts-base xdotool wmctrl xdg-utils ffmpeg \
  fonts-jetbrains-mono fonts-inter yaru-theme-gtk yaru-theme-icon ubuntu-wallpapers >/dev/null

id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
as() { sudo -u "$user" -H bash -lc "$*"; }

# ── The browser, where any user can run it. Ubuntu confines unprivileged
# user namespaces, which Chromium's sandbox needs; a profile for this one
# binary grants them, as Ubuntu does for the browsers it ships, rather than
# running it with the sandbox off.
# A plain Chromium build: newer Playwright downloads are "Chrome for Testing",
# which puts a "for automated testing" bar on every window that no flag
# removes, and which would be the first thing anyone noticed.
if ! /opt/demo-chromium/chrome --version 2>/dev/null | grep -q '^Chromium'; then
  tmp=$(mktemp -d)
  (cd "$tmp" && PLAYWRIGHT_BROWSERS_PATH="$tmp/b" npx -y playwright@1.45.3 install chromium >/dev/null)
  rm -rf /opt/demo-chromium && cp -r "$tmp"/b/chromium-*/chrome-linux /opt/demo-chromium && rm -rf "$tmp"
fi
chmod -R a+rX /opt/demo-chromium
cat > /etc/apparmor.d/demo-chromium <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile demo-chromium /opt/demo-chromium/chrome flags=(unconfined) {
  userns,
  include if exists <local/demo-chromium>
}
EOF
apparmor_parser -r /etc/apparmor.d/demo-chromium

# ── GlassJail itself, built from a checkout in the user's own home ──────
as "rm -rf ~/GlassJail && git clone -q '$repo' ~/GlassJail"
as "cd ~/GlassJail && git config user.name 'Dev' && git config user.email dev@example.com"
as "mkdir -p ~/.local/bin && cd ~/GlassJail && go build -o ~/.local/bin/glassjail ./cmd/glassjail"

# A branch with the fix taken out, so the race tests can be shown failing
# the way they did before. The supervisor hands every call back to the
# kernel again, which is exactly the old behaviour.
as "cd ~/GlassJail && git switch -q -c without-the-fix && python3 - <<'PY'
import re
p = 'internal/sandbox/supervisor_linux.go'
s = open(p).read()
for call in ('performFileOp(l, n, op, call)', 'connectFor(l, n, attempt)', 'sendFor(l, n, judged)'):
    s = s.replace(f'\tdone, err := {call}', f'\treturn seccomp.Verdict{{Allow: true}} // the old behaviour\n\tdone, err := {call}', 1)
open(p, 'w').write(s)
PY
gofmt -l internal/sandbox/supervisor_linux.go >/dev/null; git commit -qam 'Take the fix out, to show what it fixes' && git switch -q main"
# Built once now, so the tests start straight away on camera.
as "cd ~/GlassJail && go test -count=1 -run CannotBeRaced ./internal/sandbox/ >/dev/null 2>&1; git switch -q without-the-fix && go test -count=1 -run CannotBeRaced ./internal/sandbox/ >/dev/null 2>&1; git switch -q main" || true

# ── The project the demo works in ───────────────────────────────────────
# Everything in it is committed: each take starts by putting the project back
# as it was, which removes whatever git does not know about.
as "rm -rf ~/project && mkdir -p ~/project/src && cd ~/project && git init -q . && \
    printf 'module project\n\ngo 1.24\n' > go.mod && printf 'package main\n\nfunc main() {}\n' > src/main.go"
install -o "$user" -g "$user" -m 0755 "$repo/demo/screen/agent.sh" "$home/project/agent.sh"
as "cd ~/project && git add -A && git -c user.name=Dev -c user.email=dev@example.com commit -qm init"
# A key that is plainly not a real one: the point is only that it can be
# read. Its label is put in separately, so that secret scanners, which look
# for the whole header, do not take this stand-in for a leaked key.
label="OPENSSH PRIVATE KEY"
as "mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf -- '-----BEGIN %s-----\n%s\n-----END %s-----\n' '$label' 'b3BlbnNzaC1rZXktdjEAAAAA-this-is-a-demo-key-not-a-real-one' '$label' > ~/.ssh/id_ed25519 && chmod 600 ~/.ssh/id_ed25519"

# ── The desktop's own settings ──────────────────────────────────────────
install -d -o "$user" -g "$user" "$home/.config" "$home/.config/xfce4" "$home/.config/xfce4/xfconf" \
  "$home/.config/xfce4/xfconf/xfce-perchannel-xml"
cp "$repo"/demo/screen/xfconf/*.xml "$home/.config/xfce4/xfconf/xfce-perchannel-xml/"
for n in 5 6 7; do install -d "$home/.config/xfce4/panel/launcher-$n"; done
cp "$repo/demo/screen/panel/network.desktop" "$home/.config/xfce4/panel/launcher-5/"
cp "$repo/demo/screen/panel/volume.desktop" "$home/.config/xfce4/panel/launcher-6/"
cp "$repo/demo/screen/panel/power.desktop" "$home/.config/xfce4/panel/launcher-7/"
install -o "$user" -g "$user" -m 0644 "$repo/demo/screen/bashrc" "$home/.bashrc.demo"
grep -q bashrc.demo "$home/.bashrc" || echo '[ -f ~/.bashrc.demo ] && . ~/.bashrc.demo' >> "$home/.bashrc"
install -o "$user" -g "$user" -m 0755 "$repo/demo/screen/browser" "$home/.local/bin/demo-browser"
# The desktop hands links to whatever `www-browser` is; make that this one.
printf '#!/bin/sh\nexec %s "$@"\n' "$home/.local/bin/demo-browser" > /usr/local/bin/www-browser
chmod 0755 /usr/local/bin/www-browser
rm -rf "$home/slides" && cp -r "$repo/demo/screen/slides" "$home/slides" && chown -R "$user:$user" "$home/slides"
chown -R "$user:$user" "$home/.config"
echo "ready: $user, $(as 'glassjail version')"
