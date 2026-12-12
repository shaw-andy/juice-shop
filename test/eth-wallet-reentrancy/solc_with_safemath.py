#!/usr/bin/env python3
"""solc 0.6.12 wrapper.

ETHWalletBank.sol imports SafeMath from a GitHub URL. Solidity 0.6 does not
fetch that URL, and its remapping syntax treats the colon in "https:" as a
context separator. This wrapper supplies the vendored OpenZeppelin SafeMath
v3.3.0 source under that exact import string, and points the test's relative
import at the bank source Forge already loaded.
"""
import json
import os
import pathlib
import stat
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
SAFE_MATH = ROOT / "lib" / "openzeppelin-contracts" / "contracts" / "math" / "SafeMath.sol"
SAFE_MATH_URL = (
    "https://github.com/OpenZeppelin/openzeppelin-contracts/blob/release-v3.3/"
    "contracts/math/SafeMath.sol"
)
BANK_SUFFIX = "data/static/web3-snippets/ETHWalletBank.sol"
SOLC_URL = (
    "https://binaries.soliditylang.org/linux-amd64/"
    "solc-linux-amd64-v0.6.12+commit.27d51765"
)
SOLC_PATH = pathlib.Path.home() / ".local" / "share" / "svm" / "0.6.12" / "solc-0.6.12"


def real_solc():
    override = os.environ.get("SOLC_0_6_12")
    if override and os.path.isfile(override) and os.access(override, os.X_OK):
        return override
    if SOLC_PATH.is_file() and os.access(SOLC_PATH, os.X_OK):
        return str(SOLC_PATH)
    SOLC_PATH.parent.mkdir(parents=True, exist_ok=True)
    urllib.request.urlretrieve(SOLC_URL, SOLC_PATH)
    SOLC_PATH.chmod(SOLC_PATH.stat().st_mode | stat.S_IEXEC)
    return str(SOLC_PATH)


def inject(raw):
    data = json.loads(raw)
    sources = data.setdefault("sources", {})
    sources[SAFE_MATH_URL] = {"content": SAFE_MATH.read_text()}
    bank_key = next((key for key in sources if key.endswith(BANK_SUFFIX)), None)
    if bank_key is not None:
        for key, unit in sources.items():
            content = unit.get("content")
            if not content or "ETHWalletBank.sol" not in content:
                continue
            unit["content"] = content.replace(
                'import "../../../data/static/web3-snippets/ETHWalletBank.sol";',
                'import "%s";' % bank_key,
            )
    # Drop URL remappings. In solc 0.6 the colon in "https:" is a context
    # separator, so the remapping hides the source injected above.
    settings = data.setdefault("settings", {})
    remappings = []
    for remapping in settings.get("remappings", []):
        if remapping.startswith("https:") or remapping.startswith(":https:"):
            continue
        remappings.append(remapping)
    settings["remappings"] = remappings
    return json.dumps(data)


def main():
    solc = real_solc()
    if "--standard-json" in sys.argv[1:]:
        rewritten = inject(sys.stdin.read())
        completed = subprocess.run(
            [solc, *sys.argv[1:]],
            input=rewritten.encode(),
            stdout=subprocess.PIPE,
        )
        sys.stdout.buffer.write(completed.stdout)
        sys.exit(completed.returncode)
    os.execv(solc, [solc, *sys.argv[1:]])


if __name__ == "__main__":
    main()
