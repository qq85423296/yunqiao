"""No-socket unit tests for the official plugin path experiment driver."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from plugin_auth_path_experiment import (
    ENV_ADMISSION,
    ENV_CREDENTIAL,
    ENV_GRANT,
    ENV_PLUGIN,
    ExperimentFailure,
    all_checks_passed,
    assert_secret_free,
    describe_login,
    environments,
    expected_path,
    path_matches,
    render_configs,
    run,
    unavailable_ports,
)


CANARIES = {
    "plugin": "a" * 64,
    "admission": "b" * 64,
    "credential": "c" * 64,
    "grant": "d" * 64,
}


class PluginAuthPathUnitTests(unittest.TestCase):
    def test_config_env_and_argv_keep_secrets_out(self):
        server, client = render_configs()
        server_env, client_env = environments(CANARIES)
        self.assertIn('{{ .Envs.YUNQIAO_PRIVATE_PLUGIN }}', server)
        self.assertIn(ENV_ADMISSION, server)
        self.assertIn(ENV_CREDENTIAL, client)
        self.assertIn(ENV_GRANT, client)
        self.assertEqual({ENV_PLUGIN, ENV_ADMISSION}, set(server_env))
        self.assertEqual({ENV_ADMISSION, ENV_CREDENTIAL, ENV_GRANT}, set(client_env))
        self.assertNotIn(CANARIES["plugin"], client_env.values())
        self.assertNotEqual(CANARIES["plugin"], CANARIES["admission"])
        argv = ["/official/frps", "--strict-config=true", "-c", "/tmp/private.toml"]
        assert_secret_free([server, client, argv], CANARIES.values())

    def test_login_description_has_only_operation_key_types_and_match(self):
        payload = {
            "version": "0.1.0",
            "op": "Login",
            "content": {
                "user": "provider_device",
                "metas": {"credential": CANARIES["credential"]},
                "privilege_key": CANARIES["admission"],
            },
        }
        event = describe_login(payload, True)
        encoded = json.dumps(event)
        self.assertEqual("Login", event["op"])
        self.assertTrue(event["expected_path_match"])
        self.assertEqual("string", event["content_key_types"]["user"])
        self.assertEqual("object", event["content_key_types"]["metas"])
        self.assertNotIn("run_id", event["content_key_types"])
        self.assertNotIn("metas", event)
        self.assertNotIn("path", event)
        for secret in CANARIES.values():
            self.assertNotIn(secret, encoded)

    def test_path_check_is_exact_and_returns_only_boolean(self):
        expected = expected_path("private_i", CANARIES["plugin"])
        self.assertTrue(path_matches(expected, expected))
        self.assertFalse(path_matches(expected, expected.rsplit("/", 1)[0]))
        self.assertFalse(path_matches(expected, expected[:-1] + ("0" if expected[-1] != "0" else "1")))
        self.assertFalse(path_matches(expected, "/"))

    def test_nested_secret_in_evidence_is_rejected(self):
        with self.assertRaises(AssertionError):
            assert_secret_free({"safe": [{"nested": CANARIES["plugin"]}]}, CANARIES.values())
        with self.assertRaises(AssertionError):
            assert_secret_free({"status": "fail", "failure": CANARIES["admission"]}, CANARIES.values())

    def test_any_assigned_port_conflict_is_reported_without_retry(self):
        attempts = []

        class FakeSocket:
            def __init__(self, port, fail):
                self.port = port
                self.fail = fail

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def bind(self, address):
                attempts.append(address[1])
                if self.port == address[1]:
                    raise OSError("occupied")

        def factory():
            return FakeSocket(37055, True)

        conflicts = unavailable_ports(range(37050, 37070), socket_factory=factory)
        self.assertEqual([37055], conflicts)
        self.assertEqual(list(range(37050, 37070)), attempts)

    def test_failed_check_or_cleanup_cannot_be_pass(self):
        self.assertTrue(all_checks_passed({"checks": {"a": {"passed": True}}}))
        self.assertFalse(all_checks_passed({"checks": {"a": {"passed": False}}}))
        self.assertFalse(all_checks_passed({"checks": {}, "cleanup": {"all_processes_reaped": False}}))
        self.assertFalse(all_checks_passed({"checks": {}, "cleanup": {"all_ports_released": False}}))
        self.assertFalse(all_checks_passed({"checks": {"a": {"passed": True}}, "failure": {"stage": "injected"}}))
        self.assertFalse(all_checks_passed({"checks": {"a": {"passed": True}}, "cleanup": {"cleanup_errors": 1}}))
        self.assertFalse(all_checks_passed({"checks": {"a": {"passed": True}}, "temporary_directory_removed": False}))

    def test_early_exception_is_persisted_as_fail_without_socket(self):
        with tempfile.TemporaryDirectory(prefix="yq-plugin-auth-unit-") as directory:
            output = Path(directory) / "result.json"
            with mock.patch("plugin_auth_path_experiment.unavailable_ports", return_value=[]), \
                    mock.patch("plugin_auth_path_experiment.binary_info", side_effect=ExperimentFailure("injected_binary_failure")), \
                    mock.patch("plugin_auth_path_experiment.ports_released", return_value=True):
                result = run(output, bin_dir="/unused")
            with output.open(encoding="utf-8") as handle:
                persisted = json.load(handle)
        self.assertEqual("fail", result["status"])
        self.assertEqual("fail", persisted["status"])
        self.assertEqual("binary_verification", persisted["failure"]["stage"])
        self.assertEqual("injected_binary_failure", persisted["failure"]["check"])


if __name__ == "__main__":
    unittest.main()
