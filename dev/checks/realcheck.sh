set -u
source "$(dirname "$0")/common.sh"
cd $repo
d=$(mktemp -d /tmp/realcheck.XXXX); cd "$d"; git init -q .; mkdir -p src
echo 'package main' > src/main.go

echo "== default walls: go build (uses openat2?) =="
mkdir -p gob && cd gob && cat > main.go <<'EOF'
package main
import "fmt"
func main() { fmt.Println("built") }
EOF
cat > go.mod <<'EOF'
module gob
go 1.21
EOF
$G run -q -- go build -o /tmp/gob.bin . && echo "go build: OK" || echo "go build: FAILED"
cd "$d"

echo "== default walls: git status, curl, node =="
$G run -q -- git status --short >/dev/null && echo "git: OK" || echo "git: FAILED"
$G run -q -- curl -sS -o /dev/null -m 20 https://archive.ubuntu.com/ && echo "curl: OK" || echo "curl: FAILED"
command -v node >/dev/null && { $G run -q -- node -e 'require("fs").writeFileSync("n.txt","x");console.log("node ok")' && echo "node: OK" || echo "node: FAILED"; }
$G run -q -- sh -c 'echo hi > out.txt' && echo "write: OK" || echo "write: FAILED"
$G run -q -- sh -c 'echo bad > .git/hooks/pre-commit' 2>/dev/null && echo "protect: BROKEN" || echo "protect: refused (good)"

echo "== strict policy: proxy + caller identification =="
$G policy init -strict -profile git >/dev/null
python3 - <<'EOF'
import json
p=".glassjail.json"
d=json.load(open(p))
d["network"]["proxy"]["allow"]=["archive.ubuntu.com","*.ubuntu.com"]
d["network"]["proxy"]["default"]="deny"
json.dump(d,open(p,"w"),indent=2)
EOF
$G policy trust >/dev/null
$G run -q -- curl -sS -o /dev/null -m 25 https://archive.ubuntu.com/ && echo "proxy allowed: OK" || echo "proxy allowed: FAILED"
$G run -q -- curl -sS -o /dev/null -m 25 https://telemetry.vendor.example/ 2>/dev/null && echo "proxy denied: BROKEN" || echo "proxy denied: refused (good)"
echo "== npm through the proxy (no proxy password) =="
if command -v npm >/dev/null; then
  python3 - <<'EOF'
import json
p=".glassjail.json"
d=json.load(open(p))
d["network"]["proxy"]["allow"] += ["registry.npmjs.org"]
d["filesystem"]["write"] = list(dict.fromkeys(d["filesystem"]["write"] + ["~/.npm"]))
json.dump(d,open(p,"w"),indent=2)
EOF
  $G policy trust >/dev/null
  $G run -q -- npm view --json is-number version && echo "npm: OK" || echo "npm: FAILED"
else
  echo "npm: not installed"
fi
echo "== done =="
