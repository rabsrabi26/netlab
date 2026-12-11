"""Tests for platform-aware NetLab storage paths."""

import os
import tempfile
import unittest

from netlab.paths import platform_data_dir, resolve_storage_paths


class StoragePathTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = self.temp_dir.name
        self.home = os.path.join(self.root, "home")
        self.app_dir = os.path.join(self.root, "app")
        os.makedirs(self.home)
        os.makedirs(self.app_dir)

    def create_file(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(b"existing database")

    def test_windows_uses_local_app_data(self):
        result = platform_data_dir(
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.root, "Local", "NetLab"),
        )

    def test_windows_falls_back_to_home_when_local_app_data_missing(self):
        result = platform_data_dir(
            environ={},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.home, "AppData", "Local", "NetLab"),
        )

    def test_linux_uses_absolute_xdg_data_home(self):
        result = platform_data_dir(
            environ={"XDG_DATA_HOME": os.path.join(self.root, "xdg")},
            system="Linux",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.root, "xdg", "netlab"),
        )

    def test_linux_ignores_relative_xdg_data_home(self):
        result = platform_data_dir(
            environ={"XDG_DATA_HOME": "relative-data"},
            system="Linux",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.home, ".local", "share", "netlab"),
        )

    def test_linux_uses_default_when_xdg_is_missing(self):
        result = platform_data_dir(
            environ={},
            system="Linux",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.home, ".local", "share", "netlab"),
        )

    def test_termux_uses_home_relative_data_directory(self):
        result = platform_data_dir(
            environ={"PREFIX": "/data/data/com.termux/files/usr"},
            system="Linux",
            home=self.home,
        )

        self.assertEqual(
            result,
            os.path.join(self.home, ".local", "share", "netlab"),
        )

    def test_explicit_database_override_wins(self):
        explicit_db = os.path.join(self.root, "custom", "chosen.db")
        platform_db = os.path.join(
            self.root, "Local", "NetLab", "netlab.db"
        )
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        self.create_file(platform_db)
        self.create_file(legacy_db)

        result = resolve_storage_paths(
            self.app_dir,
            db_override=explicit_db,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(result.db_path, os.path.abspath(explicit_db))
        self.assertEqual(result.data_dir, os.path.dirname(os.path.abspath(explicit_db)))

    def test_existing_platform_database_is_preferred(self):
        platform_dir = os.path.join(self.root, "Local", "NetLab")
        platform_db = os.path.join(platform_dir, "netlab.db")
        self.create_file(platform_db)

        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(result.db_path, platform_db)
        self.assertEqual(result.data_dir, platform_dir)

    def test_existing_legacy_database_is_reused(self):
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        platform_dir = os.path.join(self.root, "Local", "NetLab")
        self.create_file(legacy_db)

        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(result.db_path, legacy_db)
        self.assertEqual(result.data_dir, platform_dir)

    def test_first_launch_uses_platform_database_path(self):
        platform_dir = os.path.join(self.root, "Local", "NetLab")

        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
        )

        self.assertEqual(
            result.db_path,
            os.path.join(platform_dir, "netlab.db"),
        )
        self.assertEqual(result.data_dir, platform_dir)
        self.assertFalse(os.path.exists(result.db_path))
        self.assertFalse(os.path.exists(result.data_dir))

    def test_both_existing_databases_require_explicit_choice(self):
        platform_db = os.path.join(
            self.root, "Local", "NetLab", "netlab.db"
        )
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        self.create_file(platform_db)
        self.create_file(legacy_db)

        with self.assertRaisesRegex(ValueError, "databases in both"):
            resolve_storage_paths(
                self.app_dir,
                environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
                system="Windows",
                home=self.home,
            )

    def test_frozen_portable_mode_uses_data_folder_beside_executable(self):
        portable_dir = os.path.join(self.app_dir, "data")
        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
            frozen=True,
            portable=True,
        )
        self.assertEqual(result.db_path, os.path.join(portable_dir, "netlab.db"))
        self.assertEqual(result.data_dir, portable_dir)
        self.assertFalse(os.path.exists(portable_dir))

    def test_portable_mode_respects_explicit_database_override(self):
        explicit_db = os.path.join(self.root, "chosen", "custom.db")
        result = resolve_storage_paths(
            self.app_dir,
            db_override=explicit_db,
            system="Windows",
            frozen=True,
            portable=True,
        )
        self.assertEqual(result.db_path, explicit_db)
        self.assertEqual(result.data_dir, os.path.dirname(explicit_db))

    def test_frozen_mode_ignores_legacy_database(self):
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        platform_dir = os.path.join(self.root, "Local", "NetLab")
        self.create_file(legacy_db)

        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
            frozen=True,
        )

        self.assertEqual(
            result.db_path,
            os.path.join(platform_dir, "netlab.db"),
        )
        self.assertEqual(result.data_dir, platform_dir)
        self.assertTrue(os.path.isfile(legacy_db))

    def test_frozen_mode_uses_existing_platform_database(self):
        platform_dir = os.path.join(self.root, "Local", "NetLab")
        platform_db = os.path.join(platform_dir, "netlab.db")
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        self.create_file(platform_db)
        self.create_file(legacy_db)

        result = resolve_storage_paths(
            self.app_dir,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
            frozen=True,
        )

        self.assertEqual(result.db_path, platform_db)
        self.assertEqual(result.data_dir, platform_dir)

    def test_frozen_mode_explicit_database_override_wins(self):
        explicit_db = os.path.join(self.root, "custom", "chosen.db")
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        self.create_file(legacy_db)

        result = resolve_storage_paths(
            self.app_dir,
            db_override=explicit_db,
            environ={"LOCALAPPDATA": os.path.join(self.root, "Local")},
            system="Windows",
            home=self.home,
            frozen=True,
        )

        self.assertEqual(result.db_path, os.path.abspath(explicit_db))
        self.assertEqual(
            result.data_dir,
            os.path.dirname(os.path.abspath(explicit_db)),
        )

    def test_empty_explicit_database_path_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "cannot be empty"):
            resolve_storage_paths(self.app_dir, db_override="")

    def test_resolution_does_not_modify_existing_legacy_database(self):
        legacy_db = os.path.join(self.app_dir, "netlab.db")
        original = b"preserve this database"
        os.makedirs(self.app_dir, exist_ok=True)
        with open(legacy_db, "wb") as file:
            file.write(original)

        resolve_storage_paths(
            self.app_dir,
            environ={},
            system="Linux",
            home=self.home,
        )

        with open(legacy_db, "rb") as file:
            self.assertEqual(file.read(), original)


if __name__ == "__main__":
    unittest.main()
