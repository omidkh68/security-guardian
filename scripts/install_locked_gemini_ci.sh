#!/usr/bin/env bash
# CI-only Linux runner: exact lock, no implicit lifecycle scripts.
set -euo pipefail
source_dir="$1"
tools="$2"
home="$3"
mkdir -p "$tools" "$home"
cp "$source_dir/package.json" "$source_dir/package-lock.json" "$tools/"
echo '2afed1ebe66aa4443fd4007a6db7c2aae00c35bb72ef4e72dc2dad4b6ccc7234  package-lock.json' | (cd "$tools" && sha256sum -c -)
python3 "$(dirname "$0")/verify_npm_lock_candidate.py" "$tools" "$home/gemini-candidate.json"
env -i PATH="$PATH" HOME="$home" CI=true NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ NPM_CONFIG_FETCH_RETRIES=1 NPM_CONFIG_FETCH_TIMEOUT=60000 npm ci --prefix "$tools" --ignore-scripts --no-audit --no-fund
offline() {
  sudo unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups env -i PATH="$PATH" HOME="$home" CI=true timeout 180 "$@"
}
keytar="$tools/node_modules/@github/keytar"
pty="$tools/node_modules/node-pty"
echo 'e8f9a84bce0148e543c99f776592b00882e368e48c870c292d3ff4d9844e5232  script/install.js' | (cd "$keytar" && sha256sum -c -)
echo 'd109f66e121abf3b2d7d94d18371de4155459444f5b73e7b8168426a93aebe78  scripts/post-install.js' | (cd "$pty" && sha256sum -c -)
echo '133d8fd357bdf7b30b7f0904d7abec5dadac406233ecbbff060d79ccea4358e1  binding.gyp' | (cd "$pty" && sha256sum -c -)
offline node "$keytar/script/install.js"
# Load the exact addon directly first: the vendor wrapper suppresses loader errors.
offline node -e 'require(process.argv[1])' "$keytar/build/Release/keytar.node"
# Use node-gyp bundled with the CI-selected npm and local Node headers; no network or fallback downloads.
node_root="$(dirname "$(dirname "$(realpath "$(command -v node)")")")"
gyp="$(npm root -g)/npm/node_modules/node-gyp/bin/node-gyp.js"
test -f "$gyp"
test -f "$node_root/include/node/node.h"
(cd "$pty" && offline node "$gyp" rebuild --nodedir="$node_root" --python="$(command -v python3)")
offline node "$pty/scripts/post-install.js"
# Native module loading and PTY execution are separate from CLI help; no credential access.
(cd "$tools" && offline node -e 'require("@github/keytar"); const p=require("node-pty").spawn("/bin/sh",["-c","printf SG_PTY_OK"],{name:"xterm",cols:80,rows:24}); let output=""; const timer=setTimeout(()=>{p.kill();process.exit(1)},5000); p.onData(d=>output+=d); p.onExit(e=>{clearTimeout(timer); if(e.exitCode!==0||!output.includes("SG_PTY_OK"))process.exitCode=1})')
cmp "$source_dir/package.json" "$tools/package.json"
cmp "$source_dir/package-lock.json" "$tools/package-lock.json"
test -x "$tools/node_modules/.bin/gemini"
