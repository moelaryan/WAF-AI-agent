import asyncio
import io
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from waf import iac, store, tools
from waf.iac import (
    IacError,
    IacResource,
    IacResult,
    IacReview,
    _collect,
    analyze,
    analyzer_available,
    entry_points,
    extract_files,
    module_path,
    normalize_files,
    parameters_file,
    placeholder_value,
    review_findings,
    review_summary,
    scrubbed_env,
    validate_references,
)
from waf.profile import PillarGoal, Priority, Profile
from waf.models import Pillar
from waf.store import CosmosStore, FileStore

SAMPLE = Path(__file__).resolve().parents[2] / "dashboard" / "samples" / "contoso-web"


def make_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in entries.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def sample_review(review_id: str = "iac-20260101-000000-abcd") -> IacReview:
    return IacReview(
        review_id=review_id, name="demo", baseline="Azure.Default", created_at=datetime.now(timezone.utc),
        files=["main.bicep", "modules/sql.bicep"], entry_points=["main.bicep"],
        sources={"main.bicep": "param a string\nresource x 'y' = {}\n", "modules/sql.bicep": "param b string\n"},
        resources=[IacResource(type="Microsoft.Sql/servers", name="sql1", template="main.bicep", module_path=["sql"])],
        failures=[
            IacResult(rule="Azure.SQL.MinTLS", pillar="Security", severity="High", synopsis="Use TLS 1.2 for SQL.",
                      resource_type="Microsoft.Sql/servers", resource_name="sql1", template="main.bicep", module_path=["sql"],
                      reasons=["Missing minimalTlsVersion."]),
            IacResult(rule="Azure.Storage.UseReplication", pillar="Reliability", severity="Medium", synopsis="Use geo-replicated storage.",
                      resource_type="Microsoft.Storage/storageAccounts", resource_name="st1", template="main.bicep"),
            IacResult(rule="Azure.Storage.UseReplication", pillar="Reliability", severity="Medium", synopsis="Use geo-replicated storage.",
                      resource_type="Microsoft.Storage/storageAccounts", resource_name="st2", template="main.bicep"),
        ],
        passed=12, status="completed", completed_at=datetime.now(timezone.utc),
    )


class UploadTests(unittest.TestCase):
    def test_zip_strips_wrapper_folder_and_ignores_other_files(self):
        data = make_zip({
            "proj/main.bicep": "\ufeffparam a string", "proj/modules/sql.bicep": "x", "proj/README.md": "docs",
            "proj/bicepconfig.json": "{}", "proj/.github/workflow.json": "{}",
        })
        self.assertEqual(extract_files(data, "proj.zip"), {"main.bicep": "param a string", "modules/sql.bicep": "x"})

    def test_rejects_traversal_and_bad_uploads(self):
        with self.assertRaises(IacError):
            extract_files(make_zip({"../evil.bicep": "x"}), "a.zip")
        with self.assertRaises(IacError):
            extract_files(b"PK\x03\x04garbage", "a.zip")
        with self.assertRaises(IacError):
            extract_files(b"hello", "notes.txt")
        with self.assertRaises(IacError):
            extract_files(make_zip({"README.md": "x"}), "a.zip")
        with self.assertRaises(IacError):
            normalize_files({"/etc/passwd.bicep": "x"})
        with mock.patch.object(iac, "MAX_UPLOAD_BYTES", 10), self.assertRaises(IacError):
            extract_files(b"x" * 11, "main.bicep")
        self.assertEqual(extract_files(b"param a string", "main.bicep"), {"main.bicep": "param a string"})

    def test_reference_validation(self):
        ok = {"main.bicep": "module a 'modules/a.bicep' = {}\nmodule b 'br/public:avm/res/storage/storage-account:0.9.0' = {}\n"
                            "var t = loadTextContent('data/x.txt')", "main.bicepparam": "using 'main.bicep'"}
        validate_references(ok)
        for bad in (
            "var x = loadTextContent('../../proc/1/environ')",
            "module a '../../outside.bicep' = {}",
            "module a 'br:myregistry.azurecr.io/bicep/a:v1' = {}",
            "module a 'ts:00000000-0000-0000-0000-000000000000/rg/spec:1.0' = {}",
            "import { t } from '/abs/types.bicep'",
        ):
            with self.subTest(bad=bad), self.assertRaises(IacError):
                validate_references({"sub/main.bicep": bad})

    def test_entry_points(self):
        arm = json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "resources": []})
        params = json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"})
        files = {
            "main.bicep": "module s 'modules/sql.bicep' = {}", "modules/sql.bicep": "", "app.bicep": "",
            "app.bicepparam": "using 'app.bicep'", "arm/template.json": arm, "arm/template.parameters.json": params,
            "other.json": "{}",
        }
        self.assertEqual(entry_points(files), ["app.bicepparam", "arm/template.json", "main.bicep"])


class ParameterTests(unittest.TestCase):
    def test_placeholders_respect_constraints(self):
        self.assertEqual(placeholder_value("sku", {"type": "string", "allowedValues": ["S1", "P1"]}), "S1")
        self.assertEqual(placeholder_value("location", {"type": "string"}), "eastus2")
        self.assertEqual(len(placeholder_value("name", {"type": "string", "minLength": 12})), 12)
        self.assertEqual(placeholder_value("name", {"type": "string", "maxLength": 3}), "waf")
        self.assertEqual(placeholder_value("count", {"type": "int", "minValue": 2}), 2)
        self.assertIs(placeholder_value("flag", {"type": "bool"}), False)
        self.assertEqual(placeholder_value("list", {"type": "array", "minLength": 1}), ["wafreview"])
        self.assertEqual(placeholder_value("cfg", {"$ref": "#/definitions/x"}), {})

    def test_parameters_file(self):
        template = {"parameters": {
            "location": {"type": "string", "defaultValue": "[resourceGroup().location]"},
            "name": {"type": "string"}, "tags": {"type": "object", "nullable": True}, "password": {"type": "securestring"},
        }}
        document, assumed = parameters_file(template, {"name": {"value": "real"}, "unknown": {"value": 1}}, "00-main.json")
        self.assertEqual(document["metadata"]["template"], "./00-main.json")
        self.assertEqual(document["parameters"], {"name": {"value": "real"}, "password": {"value": "wafreview"}})
        self.assertEqual(assumed, ["password"])


class MappingTests(unittest.TestCase):
    def test_module_path(self):
        template = {"resources": [{"type": "x"}, {"type": "Microsoft.Resources/deployments", "name": "sql",
                                                   "properties": {"template": {"resources": [{"type": "y"}]}}}]}
        self.assertEqual(module_path(template, "resources[1].properties.template.resources[0]"), ["sql"])
        symbolic = {"resources": {"vault": {"type": "Microsoft.Resources/deployments", "name": "[format('{0}', 'kv')]",
                                             "properties": {"template": {"resources": {"kv": {"type": "z"}}}}}}}
        self.assertEqual(module_path(symbolic, "resources['vault'].properties.template.resources['kv']"), ["vault"])
        self.assertEqual(module_path(template, "resources[9]"), [])
        self.assertEqual(module_path(template, None), [])

    def test_collect_results(self):
        review = sample_review()
        review.failures, review.resources, review.passed = [], [], 0
        templates = {"00-main.json": {"resources": [{"type": "Microsoft.Resources/deployments", "name": "sql",
                                                     "properties": {"template": {"resources": [{}]}}}]}}
        build_map = {"00-main.json": "main.bicep", "00-main.parameters.json": "main.bicep"}
        results = [
            {"rule": "Azure.Template.ParameterMetadata", "outcome": "Fail", "target_name": "00-main.json", "target_type": ".json",
             "pillar": "Operational Excellence", "severity": "Awareness", "file": "C:\\x\\waf-iac-ab\\build\\00-main.json", "reasons": []},
            {"rule": "Azure.SQL.MinTLS", "outcome": "Fail", "target_name": "sql1", "target_type": "Microsoft.Sql/servers",
             "pillar": "Security", "severity": "Critical", "file": "/tmp/waf-iac-ab/build/00-main.json",
             "path": "resources[0].properties.template.resources[0]",
             "reasons": ["Path /tmp/waf-iac-ab/build/00-main.json is wrong"]},
            {"rule": "Azure.SQL.AAD", "outcome": "Pass", "target_name": "sql1", "target_type": "Microsoft.Sql/servers",
             "file": "/tmp/waf-iac-ab/build/00-main.json", "path": "resources[0].properties.template.resources[0]"},
            {"rule": "Azure.Deployment.AdminUsername", "outcome": "Error", "target_name": "/tmp/waf-iac-ab/build/00-main.parameters.json",
             "target_type": "Microsoft.Resources/deployments", "file": "/tmp/waf-iac-ab/build/00-main.parameters.json", "reasons": ["boom"]},
        ]
        _collect(review, results, templates, build_map)
        template_rule, sql_rule = review.failures
        self.assertEqual((template_rule.resource_type, template_rule.resource_name, template_rule.severity), ("Template", "main.bicep", "Low"))
        self.assertEqual((sql_rule.module_path, sql_rule.severity, sql_rule.template), (["sql"], "High", "main.bicep"))
        self.assertEqual(sql_rule.reasons, ["Path 00-main.json is wrong"])
        self.assertEqual(review.passed, 1)
        self.assertEqual([r.name for r in review.resources], ["sql1"])
        self.assertIn("Azure.Deployment.AdminUsername: boom", review.errors)

    def test_summary_ranks_against_goals_and_lists_targets(self):
        review = sample_review()
        security_off = Profile(goals={Pillar.SECURITY: PillarGoal(priority=Priority.OFF)})
        summary = review_summary(review, security_off)
        self.assertEqual([item["rule"] for item in summary["recommendations"]], ["Azure.Storage.UseReplication"])
        self.assertEqual({t["resource"] for t in summary["recommendations"][0]["targets"]}, {"st1", "st2"})
        self.assertEqual(summary["findings_by_pillar"]["Security"]["High"], 1)
        self.assertEqual(review_summary(review, Profile())["recommendations"][0]["rule"], "Azure.SQL.MinTLS")
        ids = [f.id for f in review_findings(review)]
        self.assertEqual(ids, [f.id for f in review_findings(review)])
        self.assertEqual(len(set(ids)), 3)

    def test_scrubbed_env_drops_credentials(self):
        with mock.patch.dict(os.environ, {"IDENTITY_HEADER": "s", "AZURE_CLIENT_ID": "c", "WAF_STORE_URL": "u",
                                          "MY_SECRET": "x", "STORAGE_KEY": "k", "PATH": os.environ.get("PATH", "")}):
            env = scrubbed_env(Path(tempfile.gettempdir()))
        self.assertTrue(not {"IDENTITY_HEADER", "AZURE_CLIENT_ID", "WAF_STORE_URL", "MY_SECRET", "STORAGE_KEY"} & set(env))
        self.assertIn("PATH", env)


class StorageTests(unittest.TestCase):
    def test_file_store_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            file_store = FileStore(Path(tmp))
            asyncio.run(file_store.save_iac_review(sample_review()))
            loaded = asyncio.run(file_store.load_iac_review("iac-20260101-000000-abcd"))
            self.assertEqual(loaded, sample_review().model_copy(update={"created_at": loaded.created_at, "completed_at": loaded.completed_at}))
            self.assertEqual(asyncio.run(file_store.list_iac_reviews())[0]["failures"], 3)
            self.assertIsNone(asyncio.run(file_store.load_iac_review("iac-missing")))
            with self.assertRaises(ValueError):
                asyncio.run(file_store.load_iac_review("../profile"))

    def test_cosmos_store_chunks_and_reassembles(self):
        from tests.test_tools import FakeCosmos

        fake = FakeCosmos()
        cosmos_store = CosmosStore(fake)
        review = sample_review()
        review.sources = {f"m{i}.bicep": "x" * 40 for i in range(5)}
        with mock.patch.object(store, "LIST_CHUNK", 2), mock.patch.object(store, "SOURCE_CHUNK_CHARS", 100):
            asyncio.run(cosmos_store.save_iac_review(review))
        pk = f"iac:{review.review_id}"
        self.assertEqual(sum(1 for p, i in fake.items if p == pk and i.startswith("failures-")), 2)
        self.assertEqual(sum(1 for p, i in fake.items if p == pk and i.startswith("sources-")), 3)
        loaded = asyncio.run(cosmos_store.load_iac_review(review.review_id))
        self.assertEqual(loaded.sources, review.sources)
        self.assertEqual([f.resource_name for f in loaded.failures], ["sql1", "st1", "st2"])
        self.assertEqual(asyncio.run(cosmos_store.list_iac_reviews())[0]["review_id"], review.review_id)


class IacToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tools._store = FileStore(Path(self.tmp.name))
        self.bundled = mock.patch.object(store, "BUNDLED_PROFILE", Path(self.tmp.name) / "none.json")
        self.bundled.start()
        asyncio.run(tools._store.save_iac_review(sample_review()))

    def tearDown(self):
        self.bundled.stop()
        self.tmp.cleanup()
        tools._store = None

    def call(self, fn, **kwargs):
        return json.loads(asyncio.run(fn.func(**kwargs)))

    def test_get_review_and_source(self):
        result = self.call(tools.get_iac_review, review_id="iac-20260101-000000-abcd", pillar="Reliability")
        self.assertEqual(result["recommendations"]["total_matching"], 1)
        self.assertIn("Microsoft.Sql/servers sql1 (module sql)", result["resources_evaluated"])
        source = self.call(tools.get_iac_source, review_id="iac-20260101-000000-abcd", path="./main.bicep", start_line=2)
        self.assertEqual(source["text"], "   2: resource x 'y' = {}")
        self.assertIn("error", self.call(tools.get_iac_source, review_id="iac-20260101-000000-abcd", path="nope.bicep"))
        self.assertIn("error", self.call(tools.get_iac_review, review_id="../x"))
        self.assertEqual(self.call(tools.list_iac_reviews)[0]["rules_failed"], 2)

    def test_review_iac_validates_and_needs_an_analyzer(self):
        self.assertIn("error", self.call(tools.review_iac, files={"main.bicep": "module a '../x.bicep' = {}"}))
        with mock.patch.object(tools, "analyzer_available", return_value=(False, "missing")):
            self.assertIn("dashboard", self.call(tools.review_iac, files={"main.bicep": "param a string"})["error"])

    def test_review_iac_through_dashboard_api(self):
        api = mock.MagicMock(spec=store.ApiStore)
        api.start_iac_review = mock.AsyncMock(return_value={"review_id": "iac-20260101-000000-abcd", "status": "running"})
        api.iac_review_status = mock.AsyncMock(side_effect=[{"status": "running"}, {"status": "completed"}])
        api.load_iac_review = mock.AsyncMock(return_value=sample_review())
        api.load_profile = mock.AsyncMock(return_value=Profile())
        tools._store = api
        with mock.patch("waf.tools.asyncio.sleep", new=mock.AsyncMock()):
            result = self.call(tools.review_iac, files={"main.bicep": "param a string"}, baseline="Azure.Pillar.Security")
        api.start_iac_review.assert_awaited_once_with({"main.bicep": "param a string"}, "chat", "Azure.Pillar.Security")
        self.assertEqual(result["rules_failed"], 2)


def _psrule_installed() -> bool:
    if os.environ.get("WAF_IAC_INTEGRATION") != "1":
        return False
    available, _ = analyzer_available()
    if not available:
        return False
    check = subprocess.run([iac.pwsh_path(), "-NoProfile", "-Command", "if (Get-Module -ListAvailable PSRule.Rules.Azure) { 'yes' }"],
                           capture_output=True, text=True, timeout=120)
    return "yes" in check.stdout


@unittest.skipUnless(_psrule_installed(), "set WAF_IAC_INTEGRATION=1; needs pwsh with PSRule.Rules.Azure and the Bicep CLI")
class AnalyzerIntegrationTests(unittest.TestCase):
    def test_sample_project(self):
        files = {p.relative_to(SAMPLE).as_posix(): p.read_text(encoding="utf-8") for p in SAMPLE.rglob("*.bicep")}
        review = analyze(files, "sample")
        self.assertEqual(review.status, "completed", review.error)
        self.assertEqual(review.parameters_assumed, {"main.bicep": ["appName", "sqlAdminPassword"]})
        rules = {f.rule for f in review.failures}
        self.assertTrue({"Azure.Storage.MinTLS", "Azure.SQL.MinTLS", "Azure.KeyVault.PurgeProtect", "Azure.AppService.UseHTTPS"} <= rules)
        modules = {r.name.split("-")[0]: r.module_path for r in review.resources}
        self.assertEqual(modules["kv"], ["keyvault"])
        self.assertFalse(any("{0}" in reason for f in review.failures for reason in f.reasons))
        self.assertEqual(review.errors, [])

    def test_bicepparam_values_and_compile_errors(self):
        files = {
            "main.bicep": "param name string\nparam location string = 'eastus2'\nresource st 'Microsoft.Storage/storageAccounts@2023-05-01' = {\n"
                          "  name: name\n  location: location\n  sku: { name: 'Standard_GRS' }\n  kind: 'StorageV2'\n}\n",
            "main.bicepparam": "using 'main.bicep'\nparam name = 'stcontosoreal01'\n",
            "broken.bicep": "resource x 'Microsoft.Storage/storageAccounts@2023-05-01' = {\n",
        }
        review = analyze(files, "params", "Azure.Pillar.Reliability")
        self.assertEqual(review.status, "completed", review.error)
        self.assertEqual(review.parameters_assumed, {})
        self.assertTrue(review.compile_errors and review.compile_errors[0].startswith("broken.bicep"))
        self.assertIn("stcontosoreal01", {r.name for r in review.resources})
        self.assertNotIn("Azure.Storage.UseReplication", {f.rule for f in review.failures})


if __name__ == "__main__":
    unittest.main()
