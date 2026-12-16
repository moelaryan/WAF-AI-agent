"""Pre-deployment review of Terraform with Trivy's built-in Azure checks.

Trivy evaluates the configuration statically: no `terraform init`, no plan, no provider or module downloads,
and no cloud credentials. It runs with check updates disabled, so only the checks embedded in the pinned
binary are used, and with a dead proxy so it can't reach the network even if a code path tried. Uploaded files
are untrusted: module sources must be local paths inside the upload, and literal file() paths can't leave it.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .iac import (
    BASELINE_PILLARS,
    TERRAFORM,
    IacError,
    IacResource,
    IacResult,
    IacReview,
    _clean_message,
    _finish,
    _run,
    new_review_id,
    scrubbed_env,
)
from .models import Pillar, Severity

SEVERITY_MAP = {"critical": Severity.HIGH, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
# First match wins; titles that don't match are Security, which is what most Trivy Azure checks cover.
PILLAR_KEYWORDS: list[tuple[re.Pattern[str], Pillar]] = [
    (re.compile(r"threat|security (center|contact)|encrypt|\btls\b|https|public|secret|password", re.IGNORECASE), Pillar.SECURITY),
    (re.compile(r"backup|replicat|redundan|\bgeo\b|geo-|\bzones?\b|soft.?delet|purge", re.IGNORECASE), Pillar.RELIABILITY),
    (re.compile(r"diagnostic|\blog(s|ging|ged)?\b|monitor|alert|flow log|activit", re.IGNORECASE), Pillar.OPERATIONAL_EXCELLENCE),
    (re.compile(r"\bhttp ?/?2\b|latest http", re.IGNORECASE), Pillar.PERFORMANCE),
]
TRIVY_DOCS = "https://avd.aquasec.com/misconfig/"
# Go clients honor these, so Trivy can't open outbound connections even if it tried.
DEAD_PROXY = "http://127.0.0.1:9"

_HEADER = re.compile(r'([A-Za-z_][\w-]*)((?:[ \t]+(?:"[^"\n]*"|[A-Za-z_][\w-]*))*)[ \t]*\{')
_LABEL = re.compile(r'"([^"\n]*)"|([A-Za-z_][\w-]*)')
_ATTRIBUTE = re.compile(r"^[ \t]*([A-Za-z_][\w-]*)[ \t]*=(?!=)", re.MULTILINE)
_STRING_VALUE = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*(?:(?:#|//).*)?$')
_FILE_FUNCTION = re.compile(r'\b(file\w*|templatefile)\s*\(\s*"((?:[^"\\]|\\.)*)"')
_PATH_PREFIX = re.compile(r"^\$\{path\.(module|root|cwd)\}/?")
_ADDRESS = re.compile(r"^(?:data\.)?[A-Za-z][\w-]*\.[\w-]+(?:\[[^\]]*\])?$")


# ---------- Minimal HCL structure ----------


def mask(text: str) -> str:
    """Blank out comments, string contents, and heredoc bodies (keeping offsets and newlines) so braces and
    keywords can be matched structurally."""
    out = list(text)
    n = len(text)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    stack: list[Any] = []  # "S" for a string, or the brace depth of a ${ } interpolation
    i = 0
    while i < n:
        c = text[i]
        if stack and stack[-1] == "S":
            if c == "\\":
                blank(i, i + 2)
                i += 2
            elif c == '"':
                stack.pop()
                if stack:
                    blank(i, i + 1)
                i += 1
            elif c in "$%" and text.startswith(c + c + "{", i):
                blank(i, i + 3)
                i += 3
            elif c in "$%" and text.startswith("{", i + 1):
                blank(i, i + 2)
                stack.append(1)
                i += 2
            else:
                blank(i, i + 1)
                i += 1
            continue
        if c == "#" or text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(i, end)
            i = end
            continue
        if c == '"':
            if stack:
                blank(i, i + 1)
            stack.append("S")
            i += 1
            continue
        if text.startswith("<<", i) and (heredoc := re.compile(r"<<-?([A-Za-z_]\w*)[ \t]*\r?\n").match(text, i)):
            closing = re.compile(rf"^[ \t]*{heredoc.group(1)}[ \t]*\r?$", re.MULTILINE).search(text, heredoc.end())
            end = closing.start() if closing else n
            blank(heredoc.end(), end)
            i = closing.end() if closing else n
            continue
        if stack:
            if c == "{":
                stack[-1] += 1
            elif c == "}":
                stack[-1] -= 1
                if stack[-1] == 0:
                    stack.pop()
            blank(i, i + 1)
        i += 1
    return "".join(out)


def _matching_brace(masked: str, start: int) -> int:
    depth = 0
    for index in range(start, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(masked)


def blocks(text: str, masked: str | None = None, start: int = 0, end: int | None = None) -> list[dict[str, Any]]:
    """Blocks directly inside text[start:end]: type, labels, body offsets, and the 1-based line."""
    masked = mask(text) if masked is None else masked
    end = len(masked) if end is None else end
    found = []
    index = start
    while index < end:
        char = masked[index]
        if char == "{":
            index = _matching_brace(masked, index) + 1
            continue
        if (char.isalpha() or char == "_") and (index == 0 or masked[index - 1] in " \t\n\r{"):
            match = _HEADER.match(masked, index)
            if match and match.end() <= end:
                labels = [a or b for a, b in _LABEL.findall(text[match.start(2):match.end(2)])]
                close = _matching_brace(masked, match.end() - 1)
                found.append({"type": match.group(1), "labels": labels, "body": (match.end(), close),
                              "line": text.count("\n", 0, index) + 1})
                index = close + 1
                continue
            skip = re.compile(r"[\w-]+").match(masked, index)
            index = skip.end() if skip else index + 1
            continue
        index += 1
    return found


def attributes(text: str, masked: str, start: int, end: int) -> dict[str, str]:
    """Attributes at the top level of a block body, as raw text up to the end of the line."""
    nested = [(b["body"][0], b["body"][1]) for b in blocks(text, masked, start, end)]
    values = {}
    for match in _ATTRIBUTE.finditer(masked, start, end):
        if any(a <= match.start() <= b for a, b in nested) or _depth(masked, start, match.start()) != 0:
            continue
        line_end = text.find("\n", match.end())
        values[match.group(1)] = text[match.end(): len(text) if line_end < 0 else line_end].strip()
    return values


def _depth(masked: str, start: int, position: int) -> int:
    segment = masked[start:position]
    return segment.count("{") + segment.count("[") + segment.count("(") - segment.count("}") - segment.count("]") - segment.count(")")


def string_literal(value: str) -> str | None:
    match = _STRING_VALUE.match(value)
    if not match or "${" in match.group(1) or "%{" in match.group(1):
        return None
    return match.group(1)


# ---------- Upload checks ----------


def _is_absolute(path: str) -> bool:
    return path.startswith(("/", "\\", "~")) or bool(re.match(r"^[A-Za-z]:", path))


def module_calls(files: dict[str, str]) -> list[dict[str, Any]]:
    """Every module block: the calling file, module name, raw source, and the resolved local folder."""
    calls = []
    for path, text in files.items():
        if not path.endswith(".tf"):
            continue
        masked = mask(text)
        for block in blocks(text, masked):
            if block["type"] != "module" or not block["labels"]:
                continue
            raw = attributes(text, masked, *block["body"]).get("source")
            source = string_literal(raw) if raw is not None else None
            target = None
            if source and source.startswith(("./", "../")):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(path), source))
            calls.append({"file": path, "name": block["labels"][0], "source": source, "raw": raw, "target": target,
                          "line": block["line"]})
    return calls


def validate(files: dict[str, str]) -> None:
    """Reject module sources that would be downloaded or leave the upload, and literal file paths outside it."""
    problems = []
    for call in module_calls(files):
        where = f"{call['file']}:{call['line']} module \"{call['name']}\""
        if call["source"] is None:
            problems.append(f"{where} needs a literal source")
        elif call["target"] is None:
            problems.append(f"{where}: '{call['source']}' (only local module paths like ./modules/x are supported; "
                            "registry, Git, and URL sources aren't downloaded)")
        elif call["target"] == ".." or call["target"].startswith("../"):
            problems.append(f"{where}: '{call['source']}' points outside the uploaded files")
    for path, text in files.items():
        folder = posixpath.dirname(path)
        for match in _FILE_FUNCTION.finditer(text):
            ref = _PATH_PREFIX.sub("", match.group(2))
            if "${" in ref:
                continue
            # Relative paths resolve from the module folder or the working directory, so both must stay inside.
            targets = [posixpath.normpath(posixpath.join(base, ref or ".")) for base in (folder, "")]
            if _is_absolute(ref) or any(t == ".." or t.startswith("../") for t in targets):
                problems.append(f"{path}: {match.group(1)}(\"{match.group(2)}\") reads outside the uploaded files")
    if problems:
        raise IacError("Unsupported Terraform references: " + "; ".join(problems[:10]))


def root_modules(files: dict[str, str]) -> list[str]:
    """Folders with .tf files that no module block points at (Terraform root modules)."""
    folders = {posixpath.dirname(path) for path in files if path.endswith(".tf")}
    called = {call["target"] if call["target"] != "." else "" for call in module_calls(files) if call["target"]}
    return sorted(folders - called)


def module_paths(files: dict[str, str]) -> dict[str, list[str]]:
    """Module names from a root module down to each folder, e.g. {'modules/net': ['network']}."""
    calls = [c for c in module_calls(files) if c["target"] is not None]
    paths: dict[str, list[str]] = {root: [] for root in root_modules(files)}
    queue = list(paths)
    while queue:
        folder = queue.pop(0)
        for call in calls:
            target = "" if call["target"] == "." else call["target"]
            if posixpath.dirname(call["file"]) == folder and target not in paths:
                paths[target] = [*paths[folder], call["name"]]
                queue.append(target)
    return paths


def variable_files(files: dict[str, str], roots: list[str]) -> list[str]:
    """Variable files Terraform loads automatically for the root modules; a lone other .tfvars is used too."""
    auto = [p for p in files if posixpath.dirname(p) in roots and
            (posixpath.basename(p) == "terraform.tfvars" or p.endswith(".auto.tfvars"))]
    if auto:
        return sorted(auto)
    others = [p for p in files if p.endswith(".tfvars")]
    return others if len(others) == 1 else []


def unset_variables(files: dict[str, str], roots: list[str], var_files: list[str]) -> dict[str, list[str]]:
    """Root module variables without a default or a value in the variable files."""
    provided = set()
    for path in var_files:
        text = files[path]
        provided |= set(attributes(text, mask(text), 0, len(text)))
    missing: dict[str, list[str]] = {}
    for path, text in files.items():
        folder = posixpath.dirname(path)
        if not path.endswith(".tf") or folder not in roots:
            continue
        masked = mask(text)
        for block in blocks(text, masked):
            if block["type"] == "variable" and block["labels"] and block["labels"][0] not in provided:
                if "default" not in attributes(text, masked, *block["body"]):
                    missing.setdefault(folder or ".", []).append(block["labels"][0])
    return {folder: sorted(names) for folder, names in sorted(missing.items())}


def declared_resources(files: dict[str, str]) -> list[IacResource]:
    paths = module_paths(files)
    found = []
    for path, text in files.items():
        if not path.endswith(".tf"):
            continue
        for block in blocks(text):
            if block["type"] == "resource" and len(block["labels"]) >= 2:
                found.append(IacResource(type=block["labels"][0], name=block["labels"][1], template=path,
                                         module_path=paths.get(posixpath.dirname(path), [])))
    return sorted(found, key=lambda r: (r.template, r.module_path, r.type, r.name))


# ---------- Result mapping ----------


def pillar_for(title: str) -> Pillar:
    for pattern, pillar in PILLAR_KEYWORDS:
        if pattern.search(title or ""):
            return pillar
    return Pillar.SECURITY


def _target(cause: dict[str, Any]) -> tuple[str, str, list[str]]:
    """Resource type, name, and module path from Trivy's cause metadata."""
    resource = str(cause.get("Resource") or "")
    modules: list[str] = []
    while resource.startswith("module."):
        parts = resource.split(".", 2)
        modules.append(re.sub(r"\[.*\]$", "", parts[1]))
        resource = parts[2] if len(parts) > 2 else ""
    occurrences = cause.get("Occurrences") or []
    if not resource:
        resource = next((str(o.get("Resource")) for o in occurrences
                         if _ADDRESS.match(str(o.get("Resource") or "")) and not str(o.get("Resource")).startswith("module.")), "")
    if not modules:
        modules = [re.sub(r"\[.*\]$", "", str(o["Resource"]).split(".", 1)[1]) for o in reversed(occurrences)
                   if str(o.get("Resource") or "").startswith("module.")]
    if resource.startswith("data."):
        resource = resource[5:]
    if "." in resource:
        kind, name = resource.split(".", 1)
        return kind, name, modules
    return resource or "Terraform", resource, modules


def map_results(data: dict[str, Any], pillar: Pillar | None = None) -> tuple[list[IacResult], int, list[str]]:
    """Failed Azure checks as IacResults (one per check, file, and resource), the passed check count, and notes."""
    merged: dict[tuple, IacResult] = {}
    passed = 0
    other_providers: dict[str, int] = {}
    for result in data.get("Results") or []:
        file = str(result.get("Target") or "").replace("\\", "/")
        for item in result.get("Misconfigurations") or []:
            cause = item.get("CauseMetadata") or {}
            provider = str(cause.get("Provider") or "")
            rule = str(item.get("AVDID") or item.get("ID") or "")
            if provider.lower() != "azure" and not rule.upper().startswith(("AZU-", "AVD-AZU-")):
                if item.get("Status") == "FAIL":
                    other_providers[provider or "other"] = other_providers.get(provider or "other", 0) + 1
                continue
            if item.get("Status") == "PASS":
                passed += 1
                continue
            if item.get("Status") != "FAIL":
                continue
            title = str(item.get("Title") or rule)
            mapped = pillar_for(title)
            if pillar and mapped != pillar:
                continue
            kind, name, modules = _target(cause)
            key = (rule, file, tuple(modules), kind, name)
            message = _clean_message(str(item.get("Message") or ""))
            if key in merged:
                if message and message not in merged[key].reasons:
                    merged[key].reasons.append(message)
                continue
            merged[key] = IacResult(
                rule=rule, pillar=mapped.value,
                severity=SEVERITY_MAP.get(str(item.get("Severity") or "").lower(), Severity.LOW).value,
                synopsis=title, recommendation=str(item.get("Resolution") or ""),
                reasons=[message] if message else [],
                docs_url=str(item.get("PrimaryURL") or (TRIVY_DOCS + rule.lower().removeprefix("avd-"))),
                resource_type=kind, resource_name=name, template=file, module_path=modules,
                line=cause.get("StartLine") or None,
            )
    notes = [f"Skipped {count} failed non-Azure {provider} checks." for provider, count in sorted(other_providers.items())]
    return sorted(merged.values(), key=lambda r: (r.template, r.line or 0, r.rule)), passed, notes


# ---------- Tooling ----------


def trivy_path() -> str | None:
    return os.environ.get("WAF_TRIVY_PATH") or shutil.which("trivy")


def trivy_env(home: Path) -> dict[str, str]:
    env = {key: value for key, value in scrubbed_env(home).items()
           if not key.upper().startswith(("TRIVY_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "GOOGLE_", "AWS_"))}
    env.update({"HTTP_PROXY": DEAD_PROXY, "HTTPS_PROXY": DEAD_PROXY, "http_proxy": DEAD_PROXY, "https_proxy": DEAD_PROXY,
                "NO_PROXY": "", "no_proxy": "", "TMPDIR": str(home / "tmp"), "TMP": str(home / "tmp"), "TEMP": str(home / "tmp")})
    return env


def trivy_command(trivy: str, home: Path, output: Path, var_files: list[str], timeout: float) -> list[str]:
    command = [
        trivy, "config", ".", "--misconfig-scanners", "terraform", "--skip-check-update", "--skip-version-check",
        "--disable-telemetry", "--include-non-failures", "--format", "json", "--output", str(output),
        "--cache-dir", str(home / "cache"), "--module-dir", str(home / "modules"), "--config", "", "--ignorefile", "",
        "--timeout", f"{int(timeout)}s",
    ]
    for path in var_files:
        command += ["--tf-vars", path]
    return command


_LOG_LINE = re.compile(r"\t(WARN|ERROR|FATAL)\t(.*)")
# Expected with check updates off (embedded checks are used) and reported separately (unset variables).
_EXPECTED_LOGS = ("embedded checks", "downloadable checks", "Variable values were not found")


def _log_problems(stderr: str) -> list[str]:
    problems: list[str] = []
    for line in (stderr or "").splitlines():
        match = _LOG_LINE.search(line)
        if not match or any(skip in match.group(2) for skip in _EXPECTED_LOGS):
            continue
        problem = _clean_message(match.group(2).replace("\t", " "))
        if problem not in problems:
            problems.append(problem)
    return problems[:20]


def analyze(files: dict[str, str], name: str, baseline: str, review_id: str | None, timeout: float) -> IacReview:
    """Scan with Trivy. Called by iac.analyze after the language, rule set, and tool checks."""
    trivy = trivy_path()
    if not trivy:
        raise IacError("Terraform review needs Trivy (install trivy or set WAF_TRIVY_PATH).")
    validate(files)
    started = time.perf_counter()
    roots = root_modules(files)
    var_files = variable_files(files, roots)
    review = IacReview(
        review_id=review_id or new_review_id(), name=name, baseline=baseline, language=TERRAFORM,
        created_at=datetime.now(timezone.utc), files=sorted(files),
        entry_points=sorted(p for p in files if p.endswith(".tf") and posixpath.dirname(p) in roots),
        sources=dict(files), resources=declared_resources(files),
        parameters_assumed=unset_variables(files, roots, var_files),
    )
    if var_files:
        review.notes.append("Variable values from: " + ", ".join(var_files))
    if not roots:
        return _finish(review, started, error="No Terraform configuration (.tf) files were found.")

    with tempfile.TemporaryDirectory(prefix="waf-iac-") as tmp:
        root = Path(tmp)
        src, home = root / "src", root / "home"
        for folder in (src, home, home / "tmp", home / "cache", home / "modules"):
            folder.mkdir(parents=True)
        for path, text in files.items():
            target = src / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        env = trivy_env(home)
        version = _run([trivy, "version", "--format", "json"], root, env, 60)
        try:
            review.tools["trivy"] = json.loads(version.stdout or "{}").get("Version", "")
        except ValueError:
            review.tools["trivy"] = ""
        output = root / "trivy.json"
        process = _run(trivy_command(trivy, home, output, var_files, timeout), src, env, timeout + 30)
        if process.returncode != 0 or not output.exists():
            detail = "; ".join(_log_problems(process.stderr)) or _clean_message((process.stderr or process.stdout or "")[-800:])
            return _finish(review, started, error=f"Trivy failed: {detail or process.returncode}")
        data = json.loads(output.read_text(encoding="utf-8-sig"))
        review.compile_errors = _log_problems(process.stderr)

    review.failures, review.passed, notes = map_results(data, BASELINE_PILLARS.get(baseline))
    review.notes += notes
    return _finish(review, started)
