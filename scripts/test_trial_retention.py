import subprocess
import unittest
from unittest.mock import Mock, call, patch

from verify_trial_retention import request_graceful_stop, shared_console, stop_stage


class TrialConsoleTest(unittest.TestCase):
    def test_linux_never_calls_the_windows_api(self):
        api = Mock()
        with shared_console(False, kernel32=api) as kind:
            self.assertEqual(kind, "not-windows")
        self.assertEqual(api.mock_calls, [])

    def test_inherited_console_is_not_detached(self):
        api = Mock()
        api.GetConsoleProcessList.return_value = 1
        with shared_console(True, kernel32=api) as kind:
            self.assertEqual(kind, "inherited")
        api.AllocConsole.assert_not_called()
        api.FreeConsole.assert_not_called()

    def test_allocated_console_is_verified_and_released_after_failure(self):
        api = Mock()
        api.GetConsoleProcessList.side_effect = [0, 1]
        api.AllocConsole.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            with shared_console(True, kernel32=api) as kind:
                self.assertEqual(kind, "allocated")
                raise RuntimeError("test failure")
        api.AllocConsole.assert_called_once()
        self.assertEqual(api.GetConsoleProcessList.call_count, 2)
        api.FreeConsole.assert_called_once()

    def test_failed_allocation_is_not_detached(self):
        api = Mock()
        api.GetConsoleProcessList.return_value = 0
        api.AllocConsole.return_value = 0
        with self.assertRaisesRegex(RuntimeError, "could not be allocated"):
            with shared_console(True, kernel32=api):
                self.fail("unverified console must fail closed")
        api.FreeConsole.assert_not_called()

    def test_allocated_but_unverified_console_fails_closed_and_is_released(self):
        api = Mock()
        api.GetConsoleProcessList.return_value = 0
        api.AllocConsole.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "could not be verified"):
            with shared_console(True, kernel32=api):
                self.fail("unverified console must fail closed")
        api.FreeConsole.assert_called_once()

    def test_only_a_positive_process_group_gets_ctrl_break(self):
        proc = Mock()
        proc.pid = 0
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            request_graceful_stop(proc, True, group_break=1)
        proc.send_signal.assert_not_called()
        proc.pid = 4321
        request_graceful_stop(proc, True, group_break=1)
        proc.send_signal.assert_called_once_with(1)

    def test_posix_uses_interrupt_not_ctrl_break(self):
        proc = Mock()
        request_graceful_stop(proc, False, interrupt=2, group_break=1)
        proc.send_signal.assert_called_once_with(2)


    @patch("verify_trial_retention.request_graceful_stop")
    def test_successful_stage_rejects_already_exited_child(self, send):
        proc = Mock()
        proc.poll.return_value = 0
        with self.assertRaisesRegex(RuntimeError, "exited before graceful stop"):
            stop_stage(proc, True, require_graceful_stop=True)
        send.assert_not_called()
        proc.wait.assert_not_called()
        proc.kill.assert_not_called()

    @patch("verify_trial_retention.request_graceful_stop")
    def test_failed_stage_does_not_mask_failure_if_child_already_exited(self, send):
        proc = Mock()
        proc.poll.return_value = 1
        stop_stage(proc, True, require_graceful_stop=False)
        send.assert_not_called()
        proc.wait.assert_not_called()
        proc.kill.assert_not_called()

    @patch("verify_trial_retention.request_graceful_stop")
    def test_successful_stage_signals_and_waits_for_its_live_child(self, send):
        proc = Mock()
        proc.poll.return_value = None
        stop_stage(proc, True, require_graceful_stop=True)
        send.assert_called_once_with(proc, True)
        proc.wait.assert_called_once_with(timeout=10)
        proc.kill.assert_not_called()

    @patch("verify_trial_retention.request_graceful_stop")
    def test_timeout_forces_cleanup_but_still_fails(self, send):
        proc = Mock()
        proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired("synthetic", 10), 1]
        with self.assertRaisesRegex(RuntimeError, "forced cleanup is not a pass"):
            stop_stage(proc, True, require_graceful_stop=True)
        send.assert_called_once_with(proc, True)
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_args_list, [call(timeout=10), call(timeout=5)])


if __name__ == "__main__":
    unittest.main()
