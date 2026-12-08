#!/bin/bash
# Starts the dev user's desktop on a virtual 1920x1080 screen, :42, and
# leaves it running. Run as dev (record.sh does). Prints the environment the
# other scripts need to reach it.
set -euo pipefail
export DISPLAY=:42
pkill -u "$(id -u)" -f "Xvfb :42" 2>/dev/null || true
rm -rf /tmp/demo && mkdir -p /tmp/demo
Xvfb :42 -screen 0 1920x1080x24 -nolisten tcp -dpi 96 +extension RANDR >/tmp/demo/xvfb.log 2>&1 &
for _ in $(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done

eval "$(dbus-launch --sh-syntax)"
export XCURSOR_THEME=Yaru XCURSOR_SIZE=24
# No desktop name: xdg-open then hands links to $BROWSER, as on a plain
# window-manager setup, instead of looking for a full desktop's helpers.
unset XDG_CURRENT_DESKTOP
export NO_AT_BRIDGE=1

xfconfd >/tmp/demo/xfconfd.log 2>&1 & sleep 0.3
xfsettingsd --no-daemon >/tmp/demo/xfsettingsd.log 2>&1 &
xfwm4 --compositor=on >/tmp/demo/xfwm4.log 2>&1 &
sleep 0.5
xfdesktop >/tmp/demo/xfdesktop.log 2>&1 &
xfce4-panel >/tmp/demo/panel.log 2>&1 &
xsetroot -cursor_name left_ptr
sleep 1.5

cat > /tmp/demo/env <<EOF
export DISPLAY=$DISPLAY
export DBUS_SESSION_BUS_ADDRESS='$DBUS_SESSION_BUS_ADDRESS'
export XCURSOR_THEME=$XCURSOR_THEME XCURSOR_SIZE=$XCURSOR_SIZE
export NO_AT_BRIDGE=1
unset XDG_CURRENT_DESKTOP
EOF
echo "desktop up on $DISPLAY"
