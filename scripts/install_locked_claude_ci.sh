#!/usr/bin/env bash
# CI-only, Linux runner. No package lifecycle scripts execute during npm ci.
set -euo pipefail
source_dir="$1"
tools="$2"
home="$3"
mkdir -p "$tools" "$home"
cp "$source_dir/package.json" "$source_dir/package-lock.json" "$tools/"
echo '9daf5fcd7507de0f527936fc239a0739ac4f460ad346a438c84dc6044214968c  package-lock.json' | (cd "$tools" && sha256sum -c -)
python3 "$(dirname "$0")/verify_npm_lock_candidate.py" "$tools" "$home/claude-candidate.json"
env -i PATH="$PATH" HOME="$home" CI=true NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ NPM_CONFIG_FETCH_RETRIES=1 NPM_CONFIG_FETCH_TIMEOUT=60000 npm ci --prefix "$tools" --ignore-scripts --no-audit --no-fund
package="$tools/node_modules/@anthropic-ai/claude-code"
echo '49e8406d5d752708458b0a5c39991784102bf9aeb6488782f2b0dffe07f944eb  install.cjs' | (cd "$package" && sha256sum -c -)
# Only the reviewed exact script, as the unprivileged runner, with no network or inherited credentials.
sudo unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups env -i PATH="$PATH" HOME="$home" CI=true timeout 90 node "$package/install.cjs"
cmp "$source_dir/package.json" "$tools/package.json"
cmp "$source_dir/package-lock.json" "$tools/package-lock.json"
test -x "$tools/node_modules/.bin/claude"
