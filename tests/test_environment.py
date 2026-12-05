import unittest

from netlab.environment import detect_environment


class EnvironmentTests(unittest.TestCase):

    def test_detects_windows(self):
        env = detect_environment(environ={}, system="Windows")

        self.assertEqual(env.os_name, "windows")
        self.assertEqual(env.runtime, "python")
        self.assertTrue(env.is_windows)
        self.assertFalse(env.is_android)
        self.assertFalse(env.is_linux)
        self.assertFalse(env.is_termux)

    def test_detects_linux(self):
        env = detect_environment(environ={}, system="Linux")

        self.assertEqual(env.os_name, "linux")
        self.assertEqual(env.runtime, "python")
        self.assertTrue(env.is_linux)
        self.assertFalse(env.is_android)

    def test_detects_android_from_android_root(self):
        env = detect_environment(
            environ={"ANDROID_ROOT": "/system"},
            system="Linux",
        )

        self.assertEqual(env.os_name, "android")
        self.assertEqual(env.runtime, "python")
        self.assertTrue(env.is_android)
        self.assertFalse(env.is_linux)
        self.assertFalse(env.is_termux)

    def test_detects_termux_runtime(self):
        env = detect_environment(
            environ={"PREFIX": "/data/data/com.termux/files/usr"},
            system="Linux",
        )

        self.assertEqual(env.os_name, "android")
        self.assertEqual(env.runtime, "termux")
        self.assertTrue(env.is_android)
        self.assertTrue(env.is_termux)

    def test_termux_prefix_detection_is_case_insensitive(self):
        env = detect_environment(
            environ={"PREFIX": "/data/data/COM.TERMUX/files/usr"},
            system="Linux",
        )

        self.assertEqual(env.os_name, "android")
        self.assertTrue(env.is_termux)

    def test_termux_prefix_does_not_override_windows(self):
        env = detect_environment(
            environ={"PREFIX": "/data/data/com.termux/files/usr"},
            system="Windows",
        )

        self.assertEqual(env.os_name, "windows")
        self.assertEqual(env.runtime, "python")
        self.assertFalse(env.is_android)
        self.assertFalse(env.is_termux)

    def test_unknown_system_is_preserved(self):
        env = detect_environment(environ={}, system="Darwin")

        self.assertEqual(env.os_name, "darwin")
        self.assertEqual(env.runtime, "python")


if __name__ == "__main__":
    unittest.main()
