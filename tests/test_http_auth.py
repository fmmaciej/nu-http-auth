import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NU = shutil.which("nu")
MODULE = ROOT / "http-auth.nu"
BACKEND = ROOT / "lib/curl.nu"
STUB = ROOT / "tests/fixtures/curl-stub.py"


def value(data):
    """A JSON value decoded by Nu, without evaluating its content as Nu code."""
    return f"({json.dumps(json.dumps(data))} | from json)"


class NuHelpers:
    def nu(self, code, extra_env=None):
        environment = os.environ.copy()
        environment.update(extra_env or {})
        return subprocess.run(
            [NU, "--no-config-file", "--stdin", "-c", code],
            input="", text=True, capture_output=True, env=environment,
        )

    def evaluate(self, expression, extra_env=None):
        code = f"use {json.dumps(str(BACKEND))} *; {expression} | to json -r"
        result = self.nu(code, extra_env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)


@unittest.skipUnless(NU, "Nushell is required")
class ModuleTests(NuHelpers, unittest.TestCase):
    def test_platform_detection(self):
        cases = [
            ("windows", {}, "", "windows"),
            ("linux", {"WSL_INTEROP": "/synthetic/interop"}, "", "wsl"),
            ("linux", {"WSL_DISTRO_NAME": "synthetic"}, "", "wsl"),
            ("linux", {}, "6.0-microsoft-standard-WSL2", "wsl"),
            ("linux", {}, "6.0-generic", "linux"),
            ("macos", {}, "", "macos"),
            ("darwin", {}, "", "macos"),
            ("other", {}, "", "unknown"),
        ]
        for os_name, environment, kernel, expected in cases:
            with self.subTest(os=os_name, environment=environment, kernel=kernel):
                result = self.evaluate(
                    f"detect-platform {value(os_name)} {value(environment)} {value(kernel)}"
                )
                self.assertEqual(result, expected)

    def test_defaults_and_explicit_executable(self):
        windows = self.evaluate('resolve-config null windows {SystemRoot: "/synthetic/windows"}')
        self.assertEqual(windows["executable"].replace("\\", "/"),
                         "/synthetic/windows/System32/curl.exe")
        uppercase = self.evaluate('resolve-config null windows {SYSTEMROOT: "/synthetic/windows"}')
        self.assertEqual(uppercase["executable"], windows["executable"])
        wsl = self.evaluate("resolve-config null wsl {}")
        self.assertEqual(wsl["executable"], "curl.exe")
        explicit = self.evaluate('resolve-config {executable: "/selected/curl"} wsl {}')
        self.assertEqual(explicit["executable"], "/selected/curl")
        for platform in ("macos", "linux", "unknown"):
            result = self.evaluate(f'resolve-config {{executable: "/selected/curl"}} {platform} {{}}')
            self.assertFalse(result["ready"])
            self.assertEqual(result["reason"], "unsupported_platform")

    def test_invalid_configuration(self):
        for settings in ("not a record", [], {"executable": ""}, {"executable": 42},
                         {"backend": 42}, {"unexpected": "value"}):
            with self.subTest(settings=settings):
                result = self.evaluate(f"resolve-config {value(settings)} windows {{}}")
                self.assertEqual(result["reason"], "invalid_configuration")
        result = self.evaluate("resolve-config {backend: hurl} windows {}")
        self.assertEqual(result["reason"], "unsupported_backend")

    def test_public_namespace_preserves_builtin_get(self):
        result = self.nu(
            f"use {json.dumps(str(MODULE))}; "
            'let config = {data: [1 2]}; $config | get data | to json -r'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), [1, 2])

    def test_unsupported_platform_does_not_probe_binary(self):
        # inspect-curl accepts the platform explicitly for offline tests only;
        # the public module always detects the real platform itself.
        result = self.evaluate(
            f"inspect-curl {{executable: {json.dumps(str(STUB))}}} macos {{}}"
        )
        self.assertEqual(result["reason"], "unsupported_platform")
        self.assertFalse(result["ready"])

    def test_interactive_import_warns_without_blocking_nu(self):
        with tempfile.TemporaryDirectory(prefix="nu-http-auth-config-") as directory:
            result = subprocess.run(
                [NU, "--no-config-file", "--no-history", "--config-home", directory,
                 "--interactive", "-c",
                 f'$env.NU_HTTP_AUTH = {{backend: unavailable}}; use {json.dumps(str(MODULE))}; print "alive"'],
                input="", text=True, capture_output=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "alive")
        self.assertIn("http-auth: unsupported_backend", result.stderr)


@unittest.skipIf(os.name == "nt", "POSIX process fixture; run these offline cases via WSL")
@unittest.skipUnless(NU, "Nushell is required")
class CurlTests(NuHelpers, unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nu-http-auth-")
        self.directory = Path(self.temporary.name)
        self.stub = self.directory / "curl with spaces"
        shutil.copy2(STUB, self.stub)
        self.stub.chmod(0o700)
        self.log = self.directory / "calls.jsonl"
        self.environment = {"TEST_CURL_LOG": str(self.log)}

    def tearDown(self):
        self.temporary.cleanup()

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def inspect(self, **extra_env):
        return self.evaluate(
            f"inspect-curl {{executable: {json.dumps(str(self.stub))}}} wsl {{}}",
            {**self.environment, **extra_env},
        )

    def send(self, method="GET", response=None, body=None, headers=None, overrides=None,
             timeout="1500ms", url="https://offline.invalid/read"):
        transport = {"platform": "wsl", "backend": "curl", "executable": str(self.stub),
                     "ready": True, "reason": "ready"}
        options = (
            f"({{headers: {value(headers or {})}, body: {value(body)}, timeout: {timeout}, "
            f"proxy: null, no_proxy: null, raw: false, ssl_revoke_best_effort: false}}"
            f" | merge {value(overrides or {})})"
        )
        expression = f"request {value(transport)} {method} {value(url)} {options}"
        return self.nu(
            f"use {json.dumps(str(BACKEND))} *; {expression} | to json -r",
            {**self.environment, "TEST_CURL_RESPONSE": json.dumps(response or {})},
        )

    def test_probe_is_local_and_requires_both_features(self):
        self.assertTrue(self.inspect()["ready"])
        self.assertEqual(self.calls()[0]["argv"], ["--disable", "--version"])
        self.assertTrue(all(call["kind"] == "version" for call in self.calls()))
        for features in ("SSPI SSL", "SPNEGO SSL", "SSL", ""):
            with self.subTest(features=features):
                result = self.inspect(TEST_CURL_FEATURES=features)
                self.assertFalse(result["ready"])
                self.assertEqual(result["reason"], "missing_sspi_or_spnego")
        self.assertEqual(self.inspect(TEST_CURL_VERSION_EXIT="1")["reason"], "executable_unavailable")

    def test_explicit_missing_or_nonexecutable_has_no_fallback(self):
        for candidate in (self.directory / "missing", self.directory, self.directory / "not executable"):
            if candidate.name == "not executable":
                candidate.write_text("not an executable")
                candidate.chmod(0o600)
            with self.subTest(candidate=candidate):
                result = self.evaluate(
                    f"inspect-curl {{executable: {json.dumps(str(candidate))}}} wsl {{}}",
                    self.environment,
                )
                self.assertFalse(result["ready"])
        self.assertEqual(self.calls(), [])

    def test_failed_process_does_not_leak_its_path(self):
        self.stub = self.directory / "PRIVATE_SENTINEL_bad_launch"
        self.stub.write_text("#!/nu-http-auth-no-such-interpreter\n")
        self.stub.chmod(0o700)
        result = self.send()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("HTTP_AUTH_TRANSPORT_UNAVAILABLE", result.stderr)
        self.assertNotIn("PRIVATE_SENTINEL", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_get_returns_native_json_and_preserves_arguments(self):
        result = self.send(headers={"APP": "synthetic helper"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"data": [{"value": 1}]})
        call = self.calls()[0]
        self.assertIsNone(call["body"])
        self.assertEqual(call["argv"], [
            "--disable", "--silent", "--show-error", "--max-time", "1.5",
            "--negotiate", "--user", ":", "--request", "GET",
            "--header", "APP: synthetic helper",
            "--write-out", "\n__NU_HTTP_AUTH_STATUS__:%{http_code}:%{http_connect}",
            "https://offline.invalid/read",
        ])

    def test_post_json_is_data_not_code(self):
        sentinel = self.directory / "DO_NOT_EXECUTE"
        body = {"command": f"$(touch {sentinel}); exit 99", "items": [1, 2]}
        result = self.send("POST", body=body)
        self.assertEqual(result.returncode, 0, result.stderr)
        call = self.calls()[0]
        self.assertEqual(json.loads(call["body"]), body)
        self.assertIn("Content-Type: application/json", call["argv"])
        self.assertIn("--data-binary", call["argv"])
        self.assertFalse(sentinel.exists())

    def test_raw_text_empty_response_and_marker_like_body(self):
        for ending in ("", "\n", "\r\n", " \t\n"):
            result = self.send(response={"body": '{"data":1}', "ending": ending})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {"data": 1})
        text = "plain\n__NU_HTTP_AUTH_STATUS__:403:000\ntext"
        result = self.send(response={"body": text})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), text)
        result = self.send(response={"body": "", "http": "204"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(json.loads(result.stdout))

    def test_raw_and_connection_options_are_explicit(self):
        text = ' { "value": 1 } '
        result = self.send(
            "POST", response={"body": text}, body={"value": 1},
            headers={"content-type": "application/example+json"},
            overrides={"raw": True, "proxy": "http://proxy.invalid:8080",
                       "no_proxy": "offline.invalid", "ssl_revoke_best_effort": True},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), text)
        arguments = self.calls()[0]["argv"]
        self.assertIn("content-type: application/example+json", arguments)
        self.assertNotIn("Content-Type: application/json", arguments)
        self.assertEqual(arguments[arguments.index("--proxy") + 1], "http://proxy.invalid:8080")
        self.assertEqual(arguments[arguments.index("--noproxy") + 1], "offline.invalid")
        self.assertIn("--ssl-revoke-best-effort", arguments)
        self.assertNotIn("--insecure", arguments)
        self.assertNotIn("--ssl-no-revoke", arguments)
        self.assertNotIn("--location", arguments)

    def test_invalid_requests_fail_before_process_execution(self):
        cases = [
            ({"method": "DELETE"}, "HTTP_AUTH_UNSUPPORTED_METHOD"),
            ({"url": "file:///PRIVATE_SENTINEL"}, "HTTP_AUTH_INVALID_URL"),
            ({"timeout": "0ms"}, "HTTP_AUTH_INVALID_TIMEOUT"),
            ({"timeout": "(-1ms)"}, "HTTP_AUTH_INVALID_TIMEOUT"),
            ({"headers": {"invalid header": "value"}}, "HTTP_AUTH_INVALID_HEADERS"),
        ]
        for options, error in cases:
            with self.subTest(options=options):
                result = self.send(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertEqual(self.calls(), [])

    def test_errors_never_echo_private_response_data(self):
        cases = [
            ({"http": "401"}, "HTTP_AUTH_AUTHENTICATION_FAILED"),
            ({"http": "403"}, "HTTP_AUTH_AUTHENTICATION_FAILED"),
            ({"http": "000", "connect": "407", "exit": 56}, "HTTP_AUTH_AUTHENTICATION_FAILED"),
            ({"exit": 67, "omit_status": True}, "HTTP_AUTH_AUTHENTICATION_FAILED"),
            ({"exit": 94, "omit_status": True}, "HTTP_AUTH_AUTHENTICATION_FAILED"),
            ({"omit_status": True}, "HTTP_AUTH_STATUS_UNAVAILABLE"),
            ({"http": "00"}, "HTTP_AUTH_STATUS_UNAVAILABLE"),
            ({"http": "000"}, "HTTP_AUTH_STATUS_UNAVAILABLE"),
            ({"http": "500"}, "HTTP_AUTH_HTTP_ERROR: 500"),
            ({"http": "302"}, "HTTP_AUTH_HTTP_ERROR: 302"),
            ({"exit": 28}, "HTTP_AUTH_REQUEST_FAILED: 28"),
        ]
        for response, expected in cases:
            with self.subTest(response=response):
                result = self.send(response={**response, "body": "PRIVATE_SENTINEL",
                                             "stderr": "PRIVATE_SENTINEL"})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn(expected, result.stderr)
                self.assertNotIn("PRIVATE_SENTINEL", result.stderr)

    def test_headers_reject_newline_injection_before_execution(self):
        result = self.send(headers={"X-Test": "value\r\nAuthorization: other"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTP_AUTH_INVALID_HEADERS", result.stderr)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
