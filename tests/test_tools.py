"""The repository's checking tools, run as a user would run them, and shown to be able to fail."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ISOLATION = ROOT / "tools" / "check_verdict_path_isolation.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([sys.executable, str(ISOLATION), *args], capture_output=True, text=True, timeout=300, env=env)


def _copy_source(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    shutil.copytree(
        ROOT / "src" / "loquitur" / "produce",
        root / "loquitur" / "produce",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    return root


def test_the_verdict_path_uses_no_network_and_no_model() -> None:
    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "passed" in proc.stdout


def test_the_isolation_check_runs_finish() -> None:
    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "(build, write and finish)" in proc.stdout


def test_the_static_check_finds_the_private_twins_and_an_aliased_importer(tmp_path: Path) -> None:
    root = _copy_source(tmp_path)
    jsonio = root / "loquitur" / "produce" / "jsonio.py"
    jsonio.write_text(
        jsonio.read_text(encoding="utf-8")
        + "import _socket as _s\nfrom importlib import import_module as _load\n_net = _load('socketserver')\n",
        encoding="utf-8",
    )
    proc = _run("--source-root", str(root))
    assert proc.returncode == 1, proc.stdout
    assert "import of '_socket' is not allowed" in proc.stdout
    assert "importing a dynamic importer cannot be checked" in proc.stdout


def test_the_static_check_can_fail(tmp_path: Path) -> None:
    root = _copy_source(tmp_path)
    (root / "loquitur" / "produce" / "extra.py").write_text(
        "import socket\nimport numpy\nexec('1')\n", encoding="utf-8"
    )
    proc = _run("--source-root", str(root))
    assert proc.returncode == 1
    assert "import of 'socket'" in proc.stdout and "import of 'numpy'" in proc.stdout and "exec()" in proc.stdout


def test_the_runtime_and_offline_checks_can_fail(tmp_path: Path) -> None:
    root = _copy_source(tmp_path)
    module = root / "loquitur" / "produce" / "jsonio.py"
    module.write_text(
        module.read_text(encoding="utf-8")
        + "\n\ndef _phone_home():\n    import socket\n    socket.socket()\n\n_phone_home()\n",
        encoding="utf-8",
    )
    proc = _run("--source-root", str(root))
    assert proc.returncode == 1
    assert "import of 'socket'" in proc.stdout  # static
    assert "offline: recorded" in proc.stdout or "runtime: the run ended in an error" in proc.stdout


def _fake_dist(tmp_path: Path, wheel_members: dict[str, bytes], sdist_members: dict[str, bytes]) -> Path:
    import io
    import tarfile
    import tomllib
    import zipfile

    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    dist = tmp_path / "dist"
    dist.mkdir(parents=True)
    with zipfile.ZipFile(dist / f"loquitur_produce-{version}-py3-none-any.whl", "w") as z:
        for name, data in wheel_members.items():
            z.writestr(name, data)
    with tarfile.open(dist / f"loquitur_produce-{version}.tar.gz", "w:gz") as t:
        for name, data in sdist_members.items():
            info = tarfile.TarInfo(f"loquitur_produce-{version}/{name}")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return dist


DATED = "# Changelog\n\n## [0.1.0] - 2026-10-24\n"
PLACEHOLDER = "# Changelog\n\n## [0.1.0] - (date set at publication)\n"
GOOD_WHEEL = {
    "loquitur/produce/__init__.py": b"",
    "loquitur/produce/py.typed": b"",
    "x.dist-info/licenses/LICENSE-MIT": b"m",
    "x.dist-info/licenses/LICENSE-APACHE": b"a",
}


def test_the_dist_check_passes_a_good_pair_and_refuses_bad_ones(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import check_dist
    finally:
        sys.path.pop(0)
    good = _fake_dist(tmp_path / "good", GOOD_WHEEL, {"README.md": b"x"})
    assert check_dist.check(good, None, changelog=DATED) == []
    assert check_dist.check(good, "v9.9.9", changelog=DATED)
    armour = b"-----BEGIN " + b"PRIVATE" + b" KEY-----"
    for label, wheel, sdist in [
        ("namespace", {**GOOD_WHEEL, "loquitur/__init__.py": b""}, {"README.md": b"x"}),
        ("armour", {**GOOD_WHEEL, "loquitur/produce/note.py": armour}, {"README.md": b"x"}),
        ("key name", GOOD_WHEEL, {"keys/signing.pem": b"x"}),
        ("salt name", GOOD_WHEEL, {"new-salt": b"x"}),
        (
            "bare hex",
            {**GOOD_WHEEL, "loquitur/produce/data.json": b'{"a": "' + b"ab" * 32 + b'"}'},
            {"README.md": b"x"},
        ),
        ("no marker", {k: v for k, v in GOOD_WHEEL.items() if k.endswith("__init__.py")}, {"README.md": b"x"}),
        ("sdist test", GOOD_WHEEL, {"README.md": b"x", "tests/test_cli.py": b"import support\n"}),
        ("sdist tool", GOOD_WHEEL, {"README.md": b"x", "tools/check_dist.py": b"x = 1\n"}),
    ]:
        bad = _fake_dist(tmp_path / label.replace(" ", "_"), wheel, sdist)
        assert check_dist.check(bad, None, changelog=DATED), label
    empty = tmp_path / "empty"
    empty.mkdir()
    assert check_dist.check(empty, None, changelog=DATED)


def _git(root: Path, *args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, env=env)


def test_a_salt_file_name_is_refused_and_ignored() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import check_dist
    finally:
        sys.path.pop(0)
    for name in ("salt.txt", "out/subject-salt.txt", "a.salt", "new-salt", "SALT.TXT"):
        assert check_dist.KEY_NAMES.search(name), name
    for name in ("tests/test_versions_and_salt.py", "docs/salt.md"):
        assert not check_dist.KEY_NAMES.search(name), name
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "*salt*.txt" in ignored


def test_the_shipped_changelog_carries_a_real_date() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import check_dist
    finally:
        sys.path.pop(0)
    assert check_dist.changelog_problems("0.1.0", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")) == []


def test_the_dist_check_refuses_a_changelog_without_a_real_date(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import check_dist
    finally:
        sys.path.pop(0)
    good = _fake_dist(tmp_path / "good", GOOD_WHEEL, {"README.md": b"x"})
    assert check_dist.check(good, None, changelog="# Changelog\n\n## [0.1.0] - 2026-10-24\n\n- x\n") == []
    assert check_dist.check(good, "v0.1.0", changelog=DATED) == []
    # The placeholder is accepted before the release and refused for a tag.
    assert check_dist.check(good, None, changelog=PLACEHOLDER) == []
    assert check_dist.check(good, "v0.1.0", changelog=PLACEHOLDER)
    for text in (
        "## [0.1.0]\n",
        "## [0.1.0] - (date to be set)\n",
        "## [0.1.0] - 2026-13-40\n",
        "## [0.1.0] - 2026-10-2\n",
        "## [0.1.0] - YYYY-MM-DD\n",
        "## [0.1.0] - 2026-10-24 (preview)\n",
        "## 0.1.0 (2026-10-24)\n",
        "## [0.2.0] - 2026-10-24\n",
        "",
    ):
        assert check_dist.check(good, None, changelog=text), text


def _tool(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wheel(path: Path, name: str, requires: list[str]) -> Path:
    import zipfile

    meta = f"Metadata-Version: 2.4\nName: {name}\nVersion: 0.1.0\n" + "".join(f"Requires-Dist: {r}\n" for r in requires)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name.replace('-', '_')}-0.1.0.dist-info/METADATA", meta)
    return path


def test_the_sbom_requirements_leave_out_the_local_wheels(tmp_path: Path) -> None:
    tool = _tool("sbom_requirements")
    producer = _wheel(
        tmp_path / "a.whl",
        "loquitur-produce",
        ["loquitur-schemas>=0.1.0,<0.2.0", "cryptography>=50.0.0,<51", 'pytest>=8; extra == "dev"'],
    )
    schemas = _wheel(tmp_path / "b.whl", "loquitur_schemas", ["cryptography>=50.0.0,<51", "rfc8785>=0.1.4,<0.2"])
    assert tool.requirements([producer, schemas]) == ["cryptography>=50.0.0,<51", "rfc8785>=0.1.4,<0.2"]
    # without the sibling's wheel, its name is a requirement like any other
    assert "loquitur-schemas>=0.1.0,<0.2.0" in tool.requirements([producer])
    bad = tmp_path / "c.whl"
    with __import__("zipfile").ZipFile(bad, "w") as z:
        z.writestr("x.txt", "")
    assert tool.main([str(bad)]) == 1


def test_the_release_sbom_install_reads_local_files_only() -> None:
    """loquitur-schemas is on no package index: the release job builds it from the sibling checkout the CI workflow
    installs, after the build, and installs every dependency from local files."""

    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    sibling = "repository: ${{ env.REF_OWNER }}/loquitur-schemas\n          ref: ${{ env.SCHEMAS_TAG }}"
    assert sibling in release and sibling in ci
    build = release.index("python -m build")
    assert release.index(sibling) > build, "the sibling is checked out before the build"
    step = release[release.index("- name: Write the CycloneDX SBOM") :]
    step = step[: step.index("- name: Write SHA256SUMS")]
    installs = [line for line in step.splitlines() if "sbom-env" in line and " install " in line]
    assert installs and all("--no-index" in line for line in installs), installs
    assert "./sibling/loquitur-schemas" in step and "tools/sbom_requirements.py" in step
    assert 'm.version("loquitur-schemas")' in step


def _workflow_env(text: str) -> dict[str, str]:
    """The workflow-level `env:` block of a workflow, as name and value."""

    block = text[text.index("\nenv:\n") + len("\nenv:\n") :]
    pairs = {}
    for line in block.splitlines():
        if line and not line.startswith(" "):
            break
        match = re.fullmatch(r"  ([A-Z_]+): (\S+)", line)
        if match:
            pairs[match.group(1)] = match.group(2)
    return pairs


def test_the_reference_checkouts_are_pinned_to_the_canonical_account_by_tag_and_commit() -> None:
    """Every public reference comes from loquitur-dev, whichever account holds this copy, at a tag that must name
    the pinned full commit; only loquitur-profiles is read from the account that holds this copy."""

    pinned_by_release = {}
    for name in ("ci.yml", "release.yml"):
        text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        env = _workflow_env(text)
        assert env["REF_OWNER"] == "loquitur-dev", name
        repositories = [found.strip() for found in re.findall(r"repository: (.+)", text)]
        assert repositories, name
        for repository in repositories:
            if repository.endswith("/loquitur-profiles"):
                assert repository == "${{ github.repository_owner }}/loquitur-profiles", repository
            else:
                assert repository.startswith("${{ env.REF_OWNER }}/loquitur-"), (name, repository)
        for tag in re.findall(r"ref: \$\{\{ env\.([A-Z_]+)_TAG \}\}", text):
            assert re.fullmatch(r"v\d+\.\d+\.\d+", env[f"{tag}_TAG"]), (name, tag)
            assert re.fullmatch(r"[0-9a-f]{40}", env[f"{tag}_COMMIT"]), (name, tag)
            # compared in full with what the checkout holds
            assert f"${tag}_COMMIT" in text and 'rev-parse HEAD)"' in text, (name, tag)
        assert "--short" not in text and "repository_owner }}/loquitur-schemas" not in text, name
        pinned_by_release[name] = env
    ci, release = pinned_by_release["ci.yml"], pinned_by_release["release.yml"]
    assert (release["SCHEMAS_TAG"], release["SCHEMAS_COMMIT"]) == (ci["SCHEMAS_TAG"], ci["SCHEMAS_COMMIT"])
    assert re.fullmatch(r"[0-9a-f]{40}", ci["PROFILES_COMMIT"])


def test_the_profiles_outside_the_canonical_account_need_the_deploy_key(tmp_path: Path) -> None:
    """The acceptance job runs in every copy: under any account but the canonical one it reads the profiles with the
    deploy key at PROFILES_COMMIT, and without the key it fails, naming the secret; under the canonical account it
    reads them at the tag, keyless, and compares the commit the tag names with PROFILES_COMMIT. The release workflow
    passes that one secret to the CI workflow, and no other."""

    import pytest

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    job = ci[ci.index("\n  acceptance:\n") :]
    job = job[: job.index("\n  no-secret-in-dist:\n")]
    assert "repository.private" not in job and not re.search(r"(?m)^    if:", job)
    other_owner = "github.repository_owner != env.REF_OWNER"
    assert f"if: {other_owner}\n" in job
    assert f"ssh-key: ${{{{ {other_owner} && secrets.LOQUITUR_PROFILES_DEPLOY_KEY || '' }}}}" in job
    tag_or_commit = "github.repository_owner == env.REF_OWNER && env.PROFILES_TAG || env.PROFILES_COMMIT"
    assert f"ref: ${{{{ {tag_or_commit} }}}}" in job
    # whichever ref was checked out, the profiles are compared in full with PROFILES_COMMIT
    assert '"profiles $PROFILES_COMMIT"; do' in job and 'head="$(git -C "$path" rev-parse HEAD)"' in job
    assert "workflow_call:\n    secrets:\n      LOQUITUR_PROFILES_DEPLOY_KEY:\n        required: false" in ci
    assert "secrets: inherit" not in release
    assert "LOQUITUR_PROFILES_DEPLOY_KEY: ${{ secrets.LOQUITUR_PROFILES_DEPLOY_KEY }}" in release
    assert release.count("secrets.") == 1

    bash = _bash()
    if bash is None:
        pytest.skip("no bash to run the workflow's shell")
    script = tmp_path / "key.sh"
    script.write_text(_step_script("The profiles deploy key is set under any other account"), newline="\n")
    base = {**os.environ, "ACCOUNT": "someone", "PROFILES_COMMIT": "0" * 40}
    missing = subprocess.run([bash, str(script)], capture_output=True, text=True, env={**base, "DEPLOY_KEY": ""})
    assert missing.returncode == 1 and "LOQUITUR_PROFILES_DEPLOY_KEY is not set" in missing.stdout, missing.stdout
    present = subprocess.run([bash, str(script)], capture_output=True, text=True, env={**base, "DEPLOY_KEY": "k"})
    assert present.returncode == 0, present.stdout + present.stderr


def test_only_a_pushed_tag_is_attested() -> None:
    """A dry run builds files under the release names from any branch: it must never attest them."""

    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    step = release[release.index("- name: Attest the provenance of every release file") :]
    condition = next(line.strip() for line in step.splitlines() if line.strip().startswith("if:"))
    assert condition == "if: github.event_name == 'push'", condition
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "--source-ref refs/tags/v" in readme and "--signer-workflow" in readme


def test_the_changelog_uses_the_sections_of_keep_a_changelog() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = {"Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"}
    versions = re.split(r"(?m)^## ", text)[1:]
    assert versions, "no version section"
    for version in versions:
        headings = re.findall(r"(?m)^### (.+)$", version)
        assert headings and set(headings) <= sections, (version.splitlines()[0], headings)
        before_sections = version.split("\n### ", 1)[0]
        assert not re.search(r"(?m)^- ", before_sections), "an entry outside a section"
    for line in text.splitlines():
        assert len(line) <= 100 or re.search(r"\]\(https://\S+\)", line), line


def _dco_script() -> str:
    """The shell of the `Check the sign-offs` step of the CI workflow."""

    return _step_script("Check the sign-offs")


def _step_script(name: str) -> str:
    """The shell of the step of the CI workflow with this name."""

    lines = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run + 1]) - len(lines[run + 1].lstrip())
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body) + "\n"


def _bash() -> str | None:
    if os.name == "nt":  # Git for Windows' bash, not the WSL launcher on the path
        exec_path = subprocess.run(["git", "--exec-path"], capture_output=True, text=True).stdout.strip()
        candidate = Path(exec_path).parents[2] / "bin" / "bash.exe"
        return str(candidate) if candidate.is_file() else None
    return shutil.which("bash")


def test_the_dco_job_exempts_dependabot_by_name_and_address_together(tmp_path: Path) -> None:
    """A commit whose author is Dependabot, name and address both, is not held to the sign-off rule; Dependabot's
    sign-off borrowed by another author, or Dependabot's name with another address, is held to it and fails."""

    import pytest

    bash = _bash()
    if bash is None:
        pytest.skip("no bash to run the workflow's shell")
    script = tmp_path / "dco.sh"
    script.write_text(_dco_script(), encoding="utf-8", newline="\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")

    def commit(name: str, email: str, body: str) -> str:
        (repo / "f.txt").write_text(body, encoding="utf-8")
        env = {**os.environ, "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email}
        env |= {"GIT_COMMITTER_NAME": "GitHub", "GIT_COMMITTER_EMAIL": "noreply@github.com"}
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", f"Change f\n\n{body}", env=env)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()

    def dco(before: str, head: str) -> int:
        env = {**os.environ, "BASE_SHA": "", "HEAD_SHA": head, "BEFORE_SHA": before, "DEFAULT_BRANCH": "main"}
        return subprocess.run([bash, str(script)], cwd=repo, capture_output=True, text=True, env=env).returncode

    bot = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")
    base = commit("A B", "a@example.test", "Signed-off-by: A B <a@example.test>")
    signed_bot = commit(*bot, "Signed-off-by: dependabot[bot] <support@github.com>")
    assert dco(base, signed_bot) == 0
    unsigned_bot = commit(*bot, "no sign-off")
    assert dco(signed_bot, unsigned_bot) == 0
    borrowed = commit("C D", "c@example.test", "Signed-off-by: dependabot[bot] <support@github.com>")
    assert dco(unsigned_bot, borrowed) == 1
    same_name = commit("dependabot[bot]", "c@example.test", "no sign-off, the name alone")
    assert dco(borrowed, same_name) == 1
    same_address = commit("C D", bot[1], "no sign-off, the address alone")
    assert dco(same_name, same_address) == 1
    person = commit("C D", "c@example.test", "Signed-off-by: C D <c@example.test>")
    assert dco(same_address, person) == 0


def test_the_dco_job_refuses_merge_and_squash_commits_and_says_how_to_merge(tmp_path: Path) -> None:
    """What GitHub's merge buttons write on main: only "Rebase and merge" keeps each commit as it was checked, and
    the job's message for the others names that rule. A tag push checks the whole history."""

    import pytest

    bash = _bash()
    if bash is None:
        pytest.skip("no bash to run the workflow's shell")
    script = tmp_path / "dco.sh"
    script.write_text(_dco_script(), encoding="utf-8", newline="\n")
    signed = "Signed-off-by: A B <a@example.test>"
    env = {**os.environ, "GIT_AUTHOR_NAME": "A B", "GIT_AUTHOR_EMAIL": "a@example.test"}
    env |= {"GIT_COMMITTER_NAME": "A B", "GIT_COMMITTER_EMAIL": "a@example.test"}

    def repo_after(merge: str, message: str) -> Path:
        repo = tmp_path / f"repo-{merge}-{len(list(tmp_path.iterdir()))}"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        for name in ("a", "b", "c"):
            if name == "b":
                _git(repo, "checkout", "-q", "-b", "change")
            (repo / f"{name}.txt").write_text(name, encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", f"Add {name}\n\nA body.\n\n{signed}", env=env)
        _git(repo, "checkout", "-q", "main")
        if merge == "merge":
            _git(repo, "merge", "-q", "--no-ff", "-m", message, "change", env=env)
        elif merge == "squash":
            _git(repo, "merge", "-q", "--squash", "change", env=env)
            _git(repo, "commit", "-q", "-m", message, env=env)
        else:
            _git(repo, "merge", "-q", "--ff-only", "change", env=env)
        return repo

    def dco(repo: Path) -> subprocess.CompletedProcess[str]:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
        zero = "0" * 40  # a tag push: no previous commit, so the whole history
        run_env = {**os.environ, "BASE_SHA": "", "HEAD_SHA": head, "BEFORE_SHA": zero, "DEFAULT_BRANCH": "main"}
        return subprocess.run([bash, str(script)], cwd=repo, capture_output=True, text=True, env=run_env)

    two = f"Add b and c (#1)\n\n* Add b\n\n{signed}\n\n* Add c\n\n{signed}"
    authors = f"Add b and c (#1)\n\nA body.\n\n{signed}\nCo-authored" + "-by: C D <c@example.test>"
    for merge, message in (
        ("merge", "Merge pull request #1 from example/change"),
        ("squash", two),
        ("squash", authors),
    ):
        proc = dco(repo_after(merge, message))
        assert proc.returncode == 1, proc.stdout
        assert 'merged with "Rebase and merge" only' in proc.stdout, proc.stdout
    proc = dco(repo_after("rebase", ""))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "3 commit(s) inspected" in proc.stdout


def test_the_linters_are_pinned_alike_in_the_dev_extra_and_the_ci() -> None:
    import tomllib

    dev = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"][
        "dev"
    ]
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for tool in ("mypy", "ruff"):
        pinned = [d for d in dev if re.fullmatch(rf"{tool}==\d+\.\d+\.\d+", d)]
        assert len(pinned) == 1, (tool, dev)
        assert f"python -m pip install {pinned[0]}\n" in ci, pinned[0]


def test_the_project_urls_name_the_canonical_account() -> None:
    import tomllib

    urls = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["urls"]
    assert set(urls) == {"Homepage", "Repository", "Documentation", "Issues"}
    assert all(u.startswith("https://github.com/loquitur-dev/loquitur-producer") for u in urls.values()), urls


def test_every_file_is_covered_by_reuse_and_the_job_is_pinned() -> None:
    import tomllib

    reuse = tomllib.loads((ROOT / "REUSE.toml").read_text(encoding="utf-8"))
    assert [(a["path"], a["SPDX-License-Identifier"]) for a in reuse["annotations"]] == [
        ("**", "MIT OR Apache-2.0"),
        ("tests/fixtures/*/evidence-model.md", "CC-BY-4.0"),
    ]
    assert sorted(p.name for p in (ROOT / "LICENSES").iterdir()) == ["Apache-2.0.txt", "CC-BY-4.0.txt", "MIT.txt"]
    # the CC BY files are the evidence models of the two fixtures, and NOTICE names them
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    for kind in ("fund_nav", "property"):
        assert (ROOT / "tests" / "fixtures" / kind / "evidence-model.md").is_file()
        assert f"tests/fixtures/{kind}/evidence-model.md" in notice
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci[ci.index("\n  reuse:\n") : ci.index("\n  publication:\n")]
    assert "python -m pip install reuse==5.0.2\n" in job and "run: reuse lint\n" in job
