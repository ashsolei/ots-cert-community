#!/bin/sh
# Smoke-test a built wheel without building from or installing into the checkout.
set -eu
umask 077

usage() { echo "usage: $0 /path/to/ots_cert-*.whl" >&2; exit 2; }
[ "$#" -eq 1 ] || usage
case ${1##*/} in ots_cert-*.whl) ;; *) usage ;; esac
case $1 in /*) wheel=$1 ;; *) wheel=$(pwd -P)/$1 ;; esac
[ -f "$wheel" ] || { echo "Wheel not found: $wheel" >&2; exit 2; }

unset CDPATH
checkout=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmpbase=$(cd -P "${TMPDIR:-/tmp}" && pwd -P)
case "$tmpbase/" in "$checkout/"*) echo "TMPDIR must be outside the checkout" >&2; exit 2 ;; esac
cd "$tmpbase"
work=$(python3 -I -c 'import os, tempfile; print(tempfile.mkdtemp(prefix="ots-wheel-", dir=os.getcwd()))')
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
cd "$work"

# No ambient PYTHONPATH, pip targets, config files, cache or credentials.
clean() { env -i PATH="$PATH" HOME="$work" TMPDIR="$work" PIP_CONFIG_FILE=/dev/null "$@"; }
clean python3 -Im venv --without-pip venv
python=$work/venv/bin/python
if clean "$python" -I -c 'import ensurepip' 2>/dev/null; then
    clean "$python" -Im ensurepip
    set -- "$python" -Im pip
else
    # Also works on systems that split ensurepip out of the Python installation.
    set -- python3 -Im pip --python "$python"
fi
clean "$@" --disable-pip-version-check install --no-index --no-deps --no-cache-dir "$wheel"

community=$work/venv/bin/ots-cert
clean "$community" keygen --wallet wallet.db --public-key public.key
printf 'wheel\000artifact\r\n' > artifact
clean "$community" sign --wallet wallet.db --message artifact --signature detached.sig
clean "$community" verify --public-key public.key --message artifact --signature detached.sig
printf '!' >> artifact
if clean "$community" verify --public-key public.key --message artifact --signature detached.sig; then
    echo "Verifier accepted a modified artifact" >&2
    exit 1
else
    [ "$?" -eq 1 ] || { echo "Expected an invalid-signature exit code of 1" >&2; exit 1; }
fi

clean "$python" -I - "$wheel" "$checkout/LICENSE" <<'PY'
import sys
from importlib.metadata import distribution
from pathlib import Path
from zipfile import ZipFile

pk = Path("public.key").read_bytes()
assert len(pk) == 32 and Path("detached.sig").stat().st_size == 1696, "incorrect wire sizes"

dist = distribution("ots-cert")
files = dist.files or ()
with ZipFile(sys.argv[1]) as wheel:
    roots = {n.split("/", 1)[0] for n in wheel.namelist()}
    assert roots == {"otscert", "round4", f"ots_cert-{dist.version}.dist-info"}, roots
    payload = {n for n in wheel.namelist() if n.startswith(("otscert/", "round4/")) and not n.endswith("/")}
    required = {"otscert/cli.py", "otscert/core.py", "otscert/wallet.py", "round4/flat.py"}
    assert required <= payload, f"missing package files: {required - payload}"
    assert all(n.count("/") == 1 for n in payload), f"unexpected subpackage: {sorted(payload)}"
    for name in payload:
        assert dist.locate_file(name).read_bytes() == wheel.read(name), f"incorrect package file: {name}"
scripts = [e for e in dist.entry_points if e.group == "console_scripts"]
assert [(e.name, e.value) for e in scripts] == [("ots-cert", "otscert.cli:main")], scripts
license_text = Path(sys.argv[2]).read_bytes()
assert any(f.name == "LICENSE" and f.parts[0].endswith(".dist-info")
           and f.locate().read_bytes() == license_text for f in files), "missing or incorrect LICENSE"
PY
echo "Installed wheel passed: ${wheel##*/}"
