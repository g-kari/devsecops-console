import unittest
from unittest.mock import Mock

from verify_trial_retention import request_graceful_stop, shared_console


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


if __name__ == "__main__":
    unittest.main()
