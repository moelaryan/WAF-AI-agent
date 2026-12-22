"""Pre-deployment review of infrastructure as code: Bicep and ARM with PSRule for Azure, Terraform with Trivy.

For Bicep and ARM, the analyzer compiles each entry point with the Bicep CLI, writes a parameters file (using
values from .bicepparam or ARM parameter files, and labeled placeholders for any other required parameter),
then runs PSRule for Azure, whose rules map to the Well-Architected pillars. It needs `pwsh` with the
PSRule.Rules.Azure module and the Bicep CLI. Terraform is scanned statically with Trivy's built-in Azure checks
(see terraform.py). Both run in the dashboard container; the hosted agent requests reviews through the
dashboard's API.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .lenses import LENSES, lens_for_baseline
from .models import PILLAR_ORDER, Finding, Pillar, ScanResult, Severity, Source, make_finding_id
from .prioritize import rank_recommendations
from .profile import Profile

# Workload lenses run the full rule set (Azure.Default, or every Trivy check), then keep the lens's resource types.
LENS_BASELINES = {lens.baseline: f"{lens.name} lens" for lens in LENSES}
BASELINES = {
    "Azure.Default": "All pillars (PSRule Azure.Default)",
    "Azure.Pillar.Reliability": "Reliability",
    "Azure.Pillar.Security": "Security",
    "Azure.Pillar.CostOptimization": "Cost Optimization",
    "Azure.Pillar.OperationalExcellence": "Operational Excellence",
    "Azure.Pillar.PerformanceEfficiency": "Performance Efficiency",
    **LENS_BASELINES,
    "Azure.MCSB.v1": "Microsoft cloud security benchmark",
}
BASELINE_PILLARS = {
    "Azure.Pillar.Reliability": Pillar.RELIABILITY,
    "Azure.Pillar.Security": Pillar.SECURITY,
    "Azure.Pillar.CostOptimization": Pillar.COST,
    "Azure.Pillar.OperationalExcellence": Pillar.OPERATIONAL_EXCELLENCE,
    "Azure.Pillar.PerformanceEfficiency": Pillar.PERFORMANCE,
}
# Terraform reviews run every Trivy Azure check, then keep the pillar picked (mapped in terraform.py).
TERRAFORM_BASELINES = {"Azure.Default": "All Azure checks (Trivy)",
                       **{k: v for k, v in BASELINES.items() if k in BASELINE_PILLARS or k in LENS_BASELINES}}
BICEP, TERRAFORM = "bicep", "terraform"
IAC_EXTENSIONS = (".bicep", ".bicepparam", ".json", ".tf", ".tfvars")
# Uploaded Bicep configuration could redirect module registries or credentials, so it's ignored.
IGNORED_FILES = {"bicepconfig.json"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_TOTAL_CHARS = 2_000_000
MAX_FILE_CHARS = 500_000
MAX_FILES = 300
MAX_ENTRY_POINTS = 20
TIMEOUT_S = 300
PSRULE_SCRIPT = Path(__file__).with_name("psrule.ps1")
TEMPLATE_SCHEMA = "deploymentTemplate.json"
PARAMETERS_SCHEMA = "deploymentParameters.json"
SEVERITY_MAP = {"critical": Severity.HIGH, "important": Severity.MEDIUM, "awareness": Severity.LOW}
PLACEHOLDER = "wafreview"

# Local file references in Bicep: module, using, import ... from, extends, and load*() functions.
_REFERENCE = re.compile(
    r"(?:^|\s)(?:module\s+\w+|using|extends)\s+'([^']+)'|\bfrom\s+'([^']+)'|\bload\w*\(\s*'([^']+)'",
    re.MULTILINE,
)
_MODULE_OR_USING = re.compile(r"(?:^|\s)(?:module\s+\w+|using|extends)\s+'([^']+)'|\bfrom\s+'([^']+)'", re.MULTILINE)
_USING = re.compile(r"^\s*using\s+'([^']+)'", re.MULTILINE)
_REGISTRY = re.compile(r"^(br|ts)[:/]", re.IGNORECASE)
_PUBLIC_REGISTRY = re.compile(r"^br(/public:|:mcr\.microsoft\.com/)", re.IGNORECASE)
_TEMP_PATH = re.compile(r"[A-Za-z]:\\[^\s'\"]*?waf-iac-[^\\/\s'\"]+[\\/](?:build|src|home)[\\/]?|/[^\s'\"]*?waf-iac-[^/\s'\"]+/(?:build|src|home)/?")
_PATH_SEGMENT = re.compile(r"resources\[(\d+)\]|resources\['([^']+)'\]|resources\.([A-Za-z_][\w-]*)")


class IacError(ValueError):
    """The upload or its references can't be analyzed."""


class IacResult(BaseModel):
    rule: str
    pillar: str
    severity: str
    synopsis: str = ""
    recommendation: str = ""
    reasons: list[str] = Field(default_factory=list)
    docs_url: str = ""
    resource_type: str = ""
    resource_name: str = ""
    template: str = ""
    module_path: list[str] = Field(default_factory=list)
    line: int | None = None


class IacResource(BaseModel):
    type: str
    name: str
    template: str
    module_path: list[str] = Field(default_factory=list)


class IacReview(BaseModel):
    review_id: str
    name: str
    baseline: str
    language: str = BICEP
    created_at: datetime
    completed_at: datetime | None = None
    status: str = "completed"
    error: str | None = None
    files: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    parameters_assumed: dict[str, list[str]] = Field(default_factory=dict)
    compile_errors: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    resources: list[IacResource] = Field(default_factory=list)
    failures: list[IacResult] = Field(default_factory=list)
    passed: int = 0
    duration_s: float = 0.0
    tools: dict[str, str] = Field(default_factory=dict)
    sources: dict[str, str] = Field(default_factory=dict)


def new_review_id() -> str:
    return f"iac-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"


# ---------- Upload handling ----------


def _clean_path(path: str) -> str:
    """Normalize a relative POSIX path; reject absolute paths and traversal."""
    raw = (path or "").replace("\\", "/")
    normalized = posixpath.normpath(raw) if raw else ""
    if not normalized or normalized == "." or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw) or normalized.startswith(".."):
        raise IacError(f"Invalid file path: {path!r}")
    return normalized


def _decode(data: bytes, path: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IacError(f"{path} isn't UTF-8 text.") from exc


def is_iac_file(path: str) -> bool:
    name = posixpath.basename(path).lower()
    return name.endswith(IAC_EXTENSIONS) and name not in IGNORED_FILES and not any(
        part.startswith(".") for part in path.split("/")
    )


def _check_sizes(files: dict[str, str]) -> None:
    if not files:
        raise IacError("No .bicep, .bicepparam, ARM template (.json), or Terraform (.tf, .tfvars) files found.")
    if len(files) > MAX_FILES:
        raise IacError(f"Too many files ({len(files)}); the limit is {MAX_FILES}.")
    for path, text in files.items():
        if len(text) > MAX_FILE_CHARS:
            raise IacError(f"{path} is larger than {MAX_FILE_CHARS:,} characters.")
    if sum(len(text) for text in files.values()) > MAX_TOTAL_CHARS:
        raise IacError(f"The files total more than {MAX_TOTAL_CHARS:,} characters.")


def _strip_common_root(files: dict[str, str]) -> dict[str, str]:
    """Zip files often wrap everything in one folder; drop it so paths are short."""
    while files and all("/" in path for path in files):
        roots = {path.split("/", 1)[0] for path in files}
        if len(roots) != 1:
            break
        files = {path.split("/", 1)[1]: text for path, text in files.items()}
    return files


def extract_files(data: bytes, filename: str) -> dict[str, str]:
    """Read an uploaded .zip, .bicep, .bicepparam, or .json file into {relative path: text}."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise IacError(f"The upload is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    name = posixpath.basename(filename.replace("\\", "/")) or "upload"
    if name.lower().endswith(".zip") or data[:4] == b"PK\x03\x04":
        files: dict[str, str] = {}
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise IacError("The upload isn't a valid .zip file.") from exc
        total = 0
        for info in archive.infolist():
            if info.is_dir():
                continue
            path = _clean_path(info.filename)
            if not is_iac_file(path):
                continue
            total += info.file_size
            if info.file_size > MAX_FILE_CHARS * 4 or total > MAX_TOTAL_CHARS * 4:
                raise IacError("The .zip expands to more text than the review accepts.")
            files[path] = _decode(archive.read(info), path)
        files = _strip_common_root(_drop_unrelated_json(files))
    else:
        if not is_iac_file(name):
            raise IacError("Upload a .zip, .bicep, .bicepparam, ARM template .json, or Terraform .tf file.")
        files = {name: _decode(data, name)}
    _check_sizes(files)
    return files


def normalize_files(files: dict[str, str]) -> dict[str, str]:
    """Validate files passed inline (from the agent or tests)."""
    cleaned = {}
    for path, text in files.items():
        path = _clean_path(path)
        if not is_iac_file(path):
            raise IacError(f"{path}: only .bicep, .bicepparam, .json, .tf, and .tfvars files can be reviewed.")
        cleaned[path] = text.lstrip("\ufeff")
    cleaned = _drop_unrelated_json(cleaned)
    _check_sizes(cleaned)
    return cleaned


def _is_terraform(path: str) -> bool:
    return path.endswith((".tf", ".tfvars"))


def _drop_unrelated_json(files: dict[str, str]) -> dict[str, str]:
    """Terraform projects often carry other .json files; only ARM templates and parameters matter there."""
    if not any(_is_terraform(path) for path in files):
        return files
    return {path: text for path, text in files.items() if not path.endswith(".json")
            or _is_arm(text, TEMPLATE_SCHEMA) or _is_arm(text, PARAMETERS_SCHEMA)}


def detect_language(files: dict[str, str]) -> str:
    """'terraform' or 'bicep' (Bicep and ARM); one upload can't mix them."""
    terraform = any(_is_terraform(path) for path in files)
    if terraform and any(not _is_terraform(path) for path in files):
        raise IacError("The upload mixes Terraform with Bicep or ARM files; review each language separately.")
    return TERRAFORM if terraform else BICEP


def baselines_for(language: str) -> dict[str, str]:
    return TERRAFORM_BASELINES if language == TERRAFORM else BASELINES


def check_baseline(language: str, baseline: str) -> None:
    if baseline in baselines_for(language):
        return
    if language == TERRAFORM and baseline in BASELINES:
        raise IacError(f"The {BASELINES[baseline]} rule set is only available for Bicep and ARM; "
                       "choose all checks, a single pillar, or a workload lens for Terraform.")
    raise IacError(f"Unknown rule set {baseline!r}. Use one of: {', '.join(baselines_for(language))}.")


def psrule_baseline(baseline: str) -> str:
    """The PSRule baseline to run: workload lenses run Azure.Default and filter the results afterwards."""
    return "Azure.Default" if lens_for_baseline(baseline) else baseline


def apply_lens(review: IacReview) -> IacReview:
    """Keep the failed checks and resources on the review's workload lens resource types (no-op for other rule sets)."""
    lens = lens_for_baseline(review.baseline)
    if lens is None or lens.all_types or review.status != "completed":
        return review
    total = len(review.failures)
    review.failures = [f for f in review.failures if lens.matches(f.resource_type, f.rule)]
    review.resources = [r for r in review.resources if lens.matches(r.type)]
    review.notes.append(f"{lens.name} lens: kept {len(review.failures)} of {total} failed checks, on the resource types the "
                        "lens covers; the passed-check count covers every resource.")
    return review


def _references(text: str) -> list[str]:
    return [next(group for group in match.groups() if group) for match in _REFERENCE.finditer(text)]


def validate_references(files: dict[str, str]) -> None:
    """Every local file reference must stay inside the upload; only public registry modules are allowed.

    This keeps the Bicep compiler from reading files outside the review folder and from using the
    host's Azure credentials to fetch private registry modules or template specs. Terraform module
    sources must be local folders inside the upload (see terraform.validate).
    """
    if detect_language(files) == TERRAFORM:
        from . import terraform

        terraform.validate(files)
        return
    problems = []
    for path, text in files.items():
        if not path.endswith((".bicep", ".bicepparam")):
            continue
        folder = posixpath.dirname(path)
        for ref in _references(text):
            if _REGISTRY.match(ref):
                if not _PUBLIC_REGISTRY.match(ref):
                    problems.append(f"{path}: '{ref}' (only public registry modules, br/public or mcr.microsoft.com, are supported)")
                continue
            if ref.startswith("/") or re.match(r"^[A-Za-z]:", ref):
                problems.append(f"{path}: '{ref}' (absolute paths aren't allowed)")
                continue
            target = posixpath.normpath(posixpath.join(folder, ref))
            if target.startswith(".."):
                problems.append(f"{path}: '{ref}' points outside the uploaded files")
    if problems:
        raise IacError("Unsupported file references: " + "; ".join(problems[:10]))


def _is_arm(text: str, schema: str) -> bool:
    try:
        return schema in str(json.loads(text).get("$schema", ""))
    except (ValueError, AttributeError):
        return False


def entry_points(files: dict[str, str]) -> list[str]:
    """Files to deploy: .bicepparam files, Bicep files no other file references, and standalone ARM templates."""
    referenced: set[str] = set()
    for path, text in files.items():
        if path.endswith((".bicep", ".bicepparam")):
            folder = posixpath.dirname(path)
            for match in _MODULE_OR_USING.finditer(text):
                ref = next(group for group in match.groups() if group)
                if not _REGISTRY.match(ref):
                    referenced.add(posixpath.normpath(posixpath.join(folder, ref)))
    entries = [path for path in files if path.endswith(".bicepparam")]
    entries += [path for path in files if path.endswith(".bicep") and path not in referenced]
    entries += [path for path, text in files.items() if path.endswith(".json") and _is_arm(text, TEMPLATE_SCHEMA)]
    return sorted(entries)[:MAX_ENTRY_POINTS]


# ---------- Parameters ----------


def placeholder_value(name: str, definition: dict[str, Any]) -> Any:
    """A deterministic value that satisfies a parameter's declared constraints."""
    allowed = definition.get("allowedValues")
    if allowed:
        return allowed[0]
    kind = str(definition.get("type", "string")).lower()
    if kind == "int":
        return definition.get("minValue", 1)
    if kind == "bool":
        return False
    if kind == "array":
        return [PLACEHOLDER] * definition.get("minLength", 0)
    if kind in ("object", "secureobject") or "$ref" in definition:
        return {}
    value = "eastus2" if re.search(r"location|region", name, re.IGNORECASE) else PLACEHOLDER
    min_length, max_length = definition.get("minLength"), definition.get("maxLength")
    if min_length and len(value) < min_length:
        value = value.ljust(min_length, "x")
    if max_length and len(value) > max_length:
        value = value[:max_length]
    return value


def parameters_file(template: dict[str, Any], provided: dict[str, Any], template_name: str) -> tuple[dict[str, Any], list[str]]:
    """Build an ARM parameters file; returns it and the names of parameters that got placeholders."""
    values = {name: value for name, value in provided.items() if name in template.get("parameters", {})}
    assumed = []
    for name, definition in (template.get("parameters") or {}).items():
        if name in values or "defaultValue" in definition or definition.get("nullable"):
            continue
        values[name] = {"value": placeholder_value(name, definition)}
        assumed.append(name)
    document = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
        "contentVersion": "1.0.0.0",
        "metadata": {"template": f"./{template_name}"},
        "parameters": values,
    }
    return document, assumed


# ---------- Tooling ----------


def bicep_path() -> str | None:
    if configured := os.environ.get("WAF_BICEP_PATH"):
        return configured
    found = shutil.which("bicep")
    if found:
        return found
    azure_cli_bicep = Path.home() / ".azure" / "bin" / ("bicep.exe" if os.name == "nt" else "bicep")
    return str(azure_cli_bicep) if azure_cli_bicep.exists() else None


def pwsh_path() -> str | None:
    return os.environ.get("WAF_PWSH_PATH") or shutil.which("pwsh")


def analyzer_status() -> dict[str, dict[str, Any]]:
    """Whether each language can be reviewed here, and what's missing if not."""
    missing = [name for name, path in (("Bicep CLI", bicep_path()), ("PowerShell 7 (pwsh)", pwsh_path())) if not path]
    from .terraform import trivy_path

    return {
        BICEP: {"available": not missing,
                "reason": f"Bicep and ARM review needs {' and '.join(missing)} with the PSRule.Rules.Azure module." if missing else ""},
        TERRAFORM: {"available": bool(trivy_path()),
                    "reason": "" if trivy_path() else "Terraform review needs Trivy (install trivy or set WAF_TRIVY_PATH)."},
    }


def analyzer_available(language: str | None = None) -> tuple[bool, str]:
    """Availability for one language, or for any language when none is given (the reason lists what's missing)."""
    status = analyzer_status()
    if language:
        entry = status[language]
        return entry["available"], entry["reason"]
    reasons = " ".join(entry["reason"] for entry in status.values() if entry["reason"])
    return any(entry["available"] for entry in status.values()), reasons


_SENSITIVE_ENV = re.compile(r"^(IDENTITY_|MSI_|AZURE_|WAF_|APPSETTING_|APPLICATIONINSIGHTS|TRIVY_)|SECRET|TOKEN|PASSWORD|_KEY$|CONNECTION", re.IGNORECASE)


def scrubbed_env(home: Path) -> dict[str, str]:
    """Environment for the compiler, PSRule, and Trivy without credentials or app settings."""
    env = {key: value for key, value in os.environ.items() if not _SENSITIVE_ENV.search(key)}
    if os.name != "nt":
        env.update({"HOME": str(home), "XDG_CACHE_HOME": str(home / ".cache")})
    env.update({"POWERSHELL_TELEMETRY_OPTOUT": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "BICEP_TRACING_ENABLED": "false"})
    return env


def _clean_message(text: str) -> str:
    return _TEMP_PATH.sub("", text).strip()


def _run(command: list[str], cwd: Path, env: dict[str, str], timeout: float) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise IacError(f"{Path(command[0]).name} timed out after {int(timeout)} seconds.") from exc


def _compile_errors(process: subprocess.CompletedProcess) -> str:
    lines = [_clean_message(line) for line in (process.stderr or process.stdout or "").splitlines() if "Error" in line or "error" in line]
    return "; ".join(lines[:5]) or f"exit code {process.returncode}"


# ---------- Analysis ----------


def module_path(template: dict[str, Any], path: str | None) -> list[str]:
    """Names of the nested deployments (Bicep modules) on a PSRule target path like resources[3].properties.template.resources[0]."""
    names: list[str] = []
    node: Any = template
    if not path:
        return names
    segments = list(_PATH_SEGMENT.finditer(path))
    for index, match in enumerate(segments):
        resources = node.get("resources") if isinstance(node, dict) else None
        try:
            if match.group(1) is not None and isinstance(resources, list):
                resource = resources[int(match.group(1))]
                key = None
            else:
                key = match.group(2) or match.group(3)
                resource = resources[key] if isinstance(resources, dict) else None
        except (IndexError, KeyError, TypeError):
            return names
        if not isinstance(resource, dict):
            return names
        if index < len(segments) - 1:
            name = resource.get("name")
            names.append(name if isinstance(name, str) and not name.startswith("[") else key or "module")
            node = ((resource.get("properties") or {}).get("template")) or {}
    return names


def analyze(
    files: dict[str, str],
    name: str,
    baseline: str = "Azure.Default",
    review_id: str | None = None,
    *,
    timeout: float = TIMEOUT_S,
) -> IacReview:
    """Compile and evaluate the files. Blocking; run it in a worker thread."""
    language = detect_language(files)
    check_baseline(language, baseline)
    available, why = analyzer_available(language)
    if not available:
        raise IacError(why)
    if language == TERRAFORM:
        from . import terraform

        return apply_lens(terraform.analyze(files, name, baseline, review_id, timeout))
    validate_references(files)
    started = time.perf_counter()
    review = IacReview(
        review_id=review_id or new_review_id(), name=name, baseline=baseline, created_at=datetime.now(timezone.utc),
        files=sorted(files), entry_points=entry_points(files), sources=dict(files),
    )
    if not review.entry_points:
        return _finish(review, started, error="No Bicep or ARM template entry points were found.")

    bicep, pwsh = bicep_path(), pwsh_path()
    with tempfile.TemporaryDirectory(prefix="waf-iac-") as tmp:
        root = Path(tmp)
        src, build, home = root / "src", root / "build", root / "home"
        for folder in (src, build, home):
            folder.mkdir()
        for path, text in files.items():
            target = src / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        env = scrubbed_env(home)

        version = _run([bicep, "--version"], root, env, 60)
        review.tools["bicep"] = (version.stdout or "").replace("Bicep CLI version", "").strip().split(" ")[0]

        templates: dict[str, dict[str, Any]] = {}
        build_map: dict[str, str] = {}
        for index, entry in enumerate(review.entry_points):
            stem = f"{index:02d}-{re.sub(r'[^A-Za-z0-9_-]', '_', posixpath.splitext(posixpath.basename(entry))[0])}"
            try:
                template, provided = _compile(entry, files, src, build, stem, bicep, env, timeout)
            except IacError as exc:
                review.compile_errors.append(f"{entry}: {exc}")
                continue
            document, assumed = parameters_file(template, provided, f"{stem}.json")
            (build / f"{stem}.parameters.json").write_text(json.dumps(document), encoding="utf-8")
            if assumed:
                review.parameters_assumed[entry] = assumed
            templates[f"{stem}.json"] = template
            build_map[f"{stem}.json"] = entry
            build_map[f"{stem}.parameters.json"] = entry

        if not templates:
            return _finish(review, started, error="None of the templates compiled.")

        output = root / "psrule.json"
        process = _run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(PSRULE_SCRIPT), "-Baseline", psrule_baseline(baseline),
                        "-OutputPath", str(output)], build, env, timeout)
        if process.returncode != 0 or not output.exists():
            detail = _clean_message((process.stderr or process.stdout or "")[-800:])
            return _finish(review, started, error=f"PSRule for Azure failed: {detail or process.returncode}")
        data = json.loads(output.read_text(encoding="utf-8-sig"))

    review.tools.update({k: v for k, v in (data.get("meta") or {}).items() if v})
    review.errors = [_clean_message(message) for message in data.get("errors") or []][:20]
    _collect(review, data.get("results") or [], templates, build_map)
    return apply_lens(_finish(review, started))


def _compile(entry, files, src, build, stem, bicep, env, timeout) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compile one entry point to build/<stem>.json; return the template and any provided parameter values."""
    provided: dict[str, Any] = {}
    if entry.endswith(".bicepparam"):
        match = _USING.search(files[entry])
        if not match or _REGISTRY.match(match.group(1)):
            raise IacError("needs a 'using' statement that points to a local .bicep file")
        template_source = posixpath.normpath(posixpath.join(posixpath.dirname(entry), match.group(1)))
        values = build / f"{stem}.values.tmp"
        process = _run([bicep, "build-params", str(src / entry), "--outfile", str(values)], src, env, timeout)
        if process.returncode != 0:
            raise IacError(_compile_errors(process))
        provided = json.loads(values.read_text(encoding="utf-8-sig")).get("parameters", {})
        values.unlink()
    else:
        template_source = entry
    output = build / f"{stem}.json"
    if template_source.endswith(".json"):
        output.write_text(files[template_source], encoding="utf-8")
        sibling = template_source[: -len(".json")] + ".parameters.json"
        if sibling in files and _is_arm(files[sibling], PARAMETERS_SCHEMA):
            provided = json.loads(files[sibling]).get("parameters", {})
    else:
        process = _run([bicep, "build", str(src / template_source), "--outfile", str(output)], src, env, timeout)
        if process.returncode != 0:
            raise IacError(_compile_errors(process))
    return json.loads(output.read_text(encoding="utf-8-sig")), provided


def _collect(review: IacReview, results: list[dict[str, Any]], templates: dict[str, dict[str, Any]], build_map: dict[str, str]) -> None:
    resources: dict[tuple, IacResource] = {}
    errored = []
    for result in results:
        file_name = Path(str(result.get("file") or "")).name
        template_name = file_name if file_name in templates else file_name.replace(".parameters.json", ".json")
        entry = build_map.get(file_name) or build_map.get(template_name, "")
        target_type = str(result.get("target_type") or "")
        if target_type.startswith(".") or (target_type == "Microsoft.Resources/deployments" and str(result.get("target_name", "")).endswith(".json")):
            resource_type, resource_name, modules = "Template", entry, []
        else:
            resource_type = target_type
            resource_name = str(result.get("target_name") or "")
            modules = module_path(templates.get(template_name, {}), result.get("path"))
        if resource_type not in ("Template", "Microsoft.Resources/deployments"):
            key = (entry, tuple(modules), resource_type.lower(), resource_name.lower())
            resources.setdefault(key, IacResource(type=resource_type, name=resource_name, template=entry, module_path=modules))
        outcome = result.get("outcome")
        if outcome == "Pass":
            review.passed += 1
        elif outcome == "Error":
            errored.append(f"{result.get('rule')}: {'; '.join(result.get('reasons') or [])[:200]}")
        elif outcome == "Fail":
            pillar = str(result.get("pillar") or Pillar.OPERATIONAL_EXCELLENCE.value)
            severity = SEVERITY_MAP.get(str(result.get("severity") or "").lower(), Severity.MEDIUM)
            review.failures.append(IacResult(
                rule=str(result.get("rule")), pillar=pillar, severity=severity.value,
                synopsis=str(result.get("synopsis") or ""), recommendation=str(result.get("recommendation") or ""),
                reasons=[_clean_message(str(reason)) for reason in result.get("reasons") or []][:10],
                docs_url=str(result.get("docs") or ""), resource_type=resource_type, resource_name=resource_name,
                template=entry, module_path=modules, line=result.get("line"),
            ))
    review.errors += errored[:20]
    review.resources = sorted(resources.values(), key=lambda r: (r.template, r.module_path, r.type, r.name))


def _finish(review: IacReview, started: float, error: str | None = None) -> IacReview:
    review.status = "failed" if error else "completed"
    review.error = error
    review.completed_at = datetime.now(timezone.utc)
    review.duration_s = round(time.perf_counter() - started, 1)
    return review


# ---------- Views ----------


def _pillar(value: str) -> Pillar:
    try:
        return Pillar(value)
    except ValueError:
        return Pillar.OPERATIONAL_EXCELLENCE


def review_findings(review: IacReview) -> list[Finding]:
    findings = []
    source = Source.IAC_TERRAFORM if review.language == TERRAFORM else Source.IAC
    for result in review.failures:
        location = "/".join([result.template, *result.module_path, result.resource_type, result.resource_name])
        findings.append(Finding(
            id=make_finding_id(source, result.rule, f"{review.review_id}/{location}"),
            pillar=_pillar(result.pillar), severity=Severity(result.severity), source=source,
            title=result.synopsis or result.rule, description=result.synopsis, recommendation=result.recommendation,
            category=result.rule, rule_id=result.rule, resource_id=f"iac:{location}",
            resource_name=result.resource_name, resource_type=result.resource_type,
            learn_more_url=result.docs_url,
            evidence={"template": result.template, "module_path": result.module_path, "reasons": result.reasons, "line": result.line},
        ))
    return findings


def review_index_entry(review: IacReview) -> dict[str, Any]:
    return {
        "review_id": review.review_id,
        "name": review.name,
        "baseline": review.baseline,
        "language": review.language,
        "created_at": review.created_at.isoformat(),
        "status": review.status,
        "error": review.error,
        "files": len(review.files),
        "resources": len(review.resources),
        "failures": len(review.failures),
        "rules_failed": len({f.rule for f in review.failures}),
        "high": sum(1 for f in review.failures if f.severity == Severity.HIGH.value),
    }


def review_summary(review: IacReview, profile: Profile) -> dict[str, Any]:
    """Results ranked against the goal profile, with the affected resources for each rule."""
    findings = review_findings(review)
    pseudo = ScanResult(scan_id=review.review_id, started_at=review.created_at,
                        completed_at=review.completed_at or review.created_at, subscription_ids=[], findings=findings)
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    lens = lens_for_baseline(review.baseline)
    ranked = rank_recommendations(pseudo, profile, lens=lens)
    for item in ranked:
        item["rule"] = item["rule_id"]
        item["docs_url"] = next((f.learn_more_url for f in by_rule.get(item["rule_id"], []) if f.learn_more_url), "")
        item["targets"] = [
            {"resource": f.resource_name, "type": f.resource_type, "template": f.evidence.get("template"),
             "module_path": f.evidence.get("module_path"), "reasons": f.evidence.get("reasons"), "line": f.evidence.get("line")}
            for f in by_rule.get(item["rule_id"], [])
        ]
    by_pillar = {pillar.value: {"High": 0, "Medium": 0, "Low": 0, "total": 0} for pillar in PILLAR_ORDER}
    for finding in findings:
        by_pillar[finding.pillar.value][finding.severity.value] += 1
        by_pillar[finding.pillar.value]["total"] += 1
    return {
        **review_index_entry(review),
        "lens": baselines_for(review.language).get(review.baseline, review.baseline),
        "workload_lens": lens.describe() if lens else None,
        "completed_at": review.completed_at.isoformat() if review.completed_at else None,
        "duration_s": review.duration_s,
        "tools": review.tools,
        "file_list": review.files,
        "entry_points": review.entry_points,
        "parameters_assumed": review.parameters_assumed,
        "compile_errors": review.compile_errors,
        "errors": review.errors,
        "notes": review.notes,
        "rules_passed": review.passed,
        "findings_by_pillar": by_pillar,
        "resource_list": [r.model_dump() for r in review.resources],
        "recommendations": ranked,
    }
