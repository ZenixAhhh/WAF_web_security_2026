"""Check the live gateway's generated rule using simple ASCII inputs."""
from pathlib import Path
import re
import shutil
import subprocess

import pytest


@pytest.mark.skipif(not shutil.which("awk"), reason="Renderer needs awk")
@pytest.mark.parametrize("action", ["deny", "log"])
def test_local_rule_boundaries(action):
    renderer = Path(__file__).resolve().parents[1] / "gateway/live/render.awk"
    result = subprocess.run(
        ["awk", "-f", str(renderer)],
        input=f"0000000000000001 On 5\n1100000 q {action} cat\n",
        text=True, capture_output=True, check=True,
    )
    rule = result.stdout
    assert "t:lowercase" in rule
    assert ("deny,status:403" if action == "deny" else "pass,log") in rule
    pattern = rule.split('"')[1].removeprefix("@rx ")
    assert pattern == r"\bcat\b"
    for word in ["cat", "a cat!", "cat-food"]:
        assert re.search(pattern, word)
    for word in ["catalog", "bobcat", "cat2", "cat_food"]:
        assert not re.search(pattern, word)


@pytest.mark.skipif(not shutil.which("awk"), reason="Renderer needs awk")
@pytest.mark.parametrize("term", ["-note", "note-", "-note-", "-", "my-note"])
def test_hyphen_edges(term):
    renderer = Path(__file__).resolve().parents[1] / "gateway/live/render.awk"
    result = subprocess.run(
        ["awk", "-f", str(renderer)],
        input=f"0000000000000001 On 5\n1100000 q deny {term}\n",
        text=True, capture_output=True, check=True,
    )
    pattern = result.stdout.split('"')[1].removeprefix("@rx ")
    assert re.search(pattern, term)
    assert re.search(pattern, f"one {term}!")
    for adjacent in ["x", "2", "_"]:
        assert not re.search(pattern, adjacent + term)
        assert not re.search(pattern, term + adjacent)
