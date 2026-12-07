import subprocess
import unittest
from unittest import mock

from netlab import common


class CommonRunTests(unittest.TestCase):
    def test_windows_run_suppresses_child_console(self):
        result = subprocess.CompletedProcess(
            args=["example"], returncode=0, stdout=b"ok", stderr=b""
        )

        with mock.patch.object(common, "IS_WINDOWS", True), mock.patch.object(
            common, "_output_encoding", return_value="utf-8"
        ), mock.patch.object(
            common.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True
        ), mock.patch.object(
            common.subprocess, "run", return_value=result
        ) as run:
            code, output = common.run(["example"])

        self.assertEqual((code, output), (0, "ok"))
        self.assertEqual(
            run.call_args.kwargs["creationflags"],
            0x08000000,
        )

    def test_non_windows_run_does_not_set_windows_creation_flags(self):
        result = subprocess.CompletedProcess(
            args=["example"], returncode=0, stdout=b"ok", stderr=b""
        )

        with mock.patch.object(common, "IS_WINDOWS", False), mock.patch.object(
            common.subprocess, "run", return_value=result
        ) as run:
            code, output = common.run(["example"])

        self.assertEqual((code, output), (0, "ok"))
        self.assertNotIn("creationflags", run.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
