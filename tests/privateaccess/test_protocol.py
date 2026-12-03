"""Expected contract, written before the real-process driver."""
import socket
import struct
import tempfile
import time
import unittest


class TargetAccountingRegression(unittest.TestCase):
    def test_partial_byte_count_survives_target_timeout(self):
        from experiment import Lab, wait_for
        with tempfile.TemporaryDirectory(prefix='yq-target-accounting-') as directory:
            lab = Lab(directory)
            try:
                port = lab.target('a')
                with socket.create_connection(('127.0.0.1', port), 2) as client:
                    client.settimeout(4)
                    started = time.monotonic()
                    client.sendall(b'x')
                    self.assertTrue(wait_for(lambda: lab.counts['a'] == 1, timeout=1))
                    # The open write side forces recv() to hit its two-second timeout.
                    self.assertEqual(b'', client.recv(3))
                    elapsed = time.monotonic() - started
                    self.assertGreaterEqual(elapsed, 2)
                    self.assertTrue(wait_for(lab.targets_idle, timeout=1))
                    self.assertEqual(1, lab.counts['a'])
            finally:
                lab.cleanup()
            self.assertTrue(lab.results['cleanup']['all_ports_released'])
    def test_target_snapshot_waits_for_handler_and_quiet_window(self):
        from experiment import Lab
        with tempfile.TemporaryDirectory(prefix='yq-target-barrier-') as directory:
            lab = Lab(directory)
            try:
                port = lab.target('a')
                with socket.create_connection(('127.0.0.1', port), 2) as client:
                    client.settimeout(4)
                    client.sendall(b'z')
                    started = time.monotonic()
                    snapshot = lab.target_snapshot()
                    elapsed = time.monotonic() - started
                    self.assertGreaterEqual(elapsed, 4.1)
                    self.assertEqual({'a': 1, 'b': 0}, snapshot)
                    self.assertEqual(b'', client.recv(1))
                self.assertTrue(lab.targets_idle())
            finally:
                lab.cleanup()
            self.assertTrue(lab.results['cleanup']['all_ports_released'])

    def test_partial_byte_count_survives_send_error(self):
        from experiment import Lab
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory(prefix='yq-target-send-error-') as directory:
            lab = Lab(directory)
            request = Mock()
            request.recv.side_effect = [b'q', b'']
            request.sendall.side_effect = BrokenPipeError('injected send error')
            lab.handle_target(request, 'a')
            request.sendall.assert_called_once_with(b'a:q')
            self.assertEqual({'a': 1, 'b': 0}, lab.counts)
            self.assertTrue(lab.targets_idle())

    def test_partial_byte_count_survives_connection_reset(self):
        from experiment import Lab, wait_for
        with tempfile.TemporaryDirectory(prefix='yq-target-accounting-error-') as directory:
            lab = Lab(directory)
            try:
                port = lab.target('a')
                client = socket.create_connection(('127.0.0.1', port), 2)
                client.sendall(b'y')
                self.assertTrue(wait_for(lambda: lab.counts['a'] == 1, timeout=1))
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                client.close()
                self.assertTrue(wait_for(lab.targets_idle, timeout=3))
                self.assertEqual(1, lab.counts['a'])
            finally:
                lab.cleanup()
            self.assertTrue(lab.results['cleanup']['all_ports_released'])


class PrivateProtocolContract(unittest.TestCase):
    def test_real_official_matrix(self):
        from experiment import run
        result = run()
        required = {
            'stcp_a', 'stcp_b', 'concurrent_isolation', 'wrong_secret',
            'wrong_server_user', 'wrong_server_name', 'cross_instance', 'cross_visitor',
            'wrong_metadata', 'wrong_role', 'wrong_admission',
            'visitor_new_proxy', 'forged_provider', 'policy_missing',
            'policy_expired', 'plugin_offline', 'run_id_lifecycle',
            'verify_xtcp_fallback', 'raw_visitor_positive', 'anonymous_visitor',
        }
        self.assertEqual(required, set(result['checks']))
        for name, check in result['checks'].items():
            with self.subTest(name=name):
                self.assertTrue(check['passed'], check)
        self.assertTrue(result['cleanup']['all_processes_reaped'])
        self.assertTrue(result['cleanup']['all_ports_released'])
        self.assertEqual('not_run', result['xtcp_direct'])
        self.assertTrue(all(x['exit_code'] == 0 for x in result['config_verify']))
        events = result['events']
        self.assertEqual(list(range(1, len(events) + 1)), [e['seq'] for e in events])
        for identity in ('provider-a', 'provider-b', 'visitor-a', 'visitor-b'):
            self.assertTrue(any(e['op'] == 'Login' and e['identity'] == identity and e['allowed'] for e in events))
        for event in events:
            if event['op'] == 'NewProxy':
                self.assertEqual(['metas', 'run_id', 'user'], event['user_fields'])
                self.assertTrue(event['run_id_present'])
            self.assertNotIn('sk', event)
            self.assertNotIn('privilege_key', event)



if __name__ == '__main__':
    unittest.main()
