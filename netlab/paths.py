"""Platform-aware paths for NetLab application data and its database."""

import os
from dataclasses import dataclass

from .environment import detect_environment


@dataclass(frozen=True)
class StoragePaths:
    """Resolved locations for the database and application data."""

    db_path: str
    data_dir: str


def platform_data_dir(environ=None, system=None, home=None):
    """Return the platform's default writable NetLab data directory."""
    env = os.environ if environ is None else environ
    detected = detect_environment(environ=env, system=system)

    home_dir = os.path.abspath(
        os.path.expanduser(home if home is not None else os.path.expanduser("~"))
    )

    if detected.is_windows:
        local_app_data = env.get("LOCALAPPDATA")
        if local_app_data:
            return os.path.abspath(os.path.join(local_app_data, "NetLab"))
        return os.path.join(home_dir, "AppData", "Local", "NetLab")

    if detected.is_linux:
        xdg_data_home = env.get("XDG_DATA_HOME")
        if xdg_data_home and os.path.isabs(xdg_data_home):
            return os.path.abspath(os.path.join(xdg_data_home, "netlab"))

    # Linux, Android/Termux, and other runtimes use a home-relative
    # location unless a platform-specific policy is added later.
    return os.path.join(home_dir, ".local", "share", "netlab")


def resolve_storage_paths(
    app_dir,
    db_override=None,
    environ=None,
    system=None,
    home=None,
    frozen=False,
    portable=False,
):
    """Resolve database and data paths without moving or creating files.

    An explicit database path takes precedence. Otherwise, an existing
    platform database is preferred, followed by the legacy database beside
    the application entry point. If neither exists, use the platform path.

    If both default database locations exist, require an explicit choice.
    """
    if db_override is not None:
        if not os.fspath(db_override):
            raise ValueError("The database path cannot be empty.")

        db_path = os.path.abspath(os.path.expanduser(os.fspath(db_override)))
        return StoragePaths(
            db_path=db_path,
            data_dir=os.path.dirname(db_path),
        )

    app_dir = os.path.abspath(os.fspath(app_dir))
    data_dir = platform_data_dir(
        environ=environ,
        system=system,
        home=home,
    )

    platform_db = os.path.join(data_dir, "netlab.db")
    detected = detect_environment(environ=environ, system=system)

    if frozen:
        if portable and detected.is_windows:
            data_dir = os.path.join(app_dir, "data")
            return StoragePaths(
                db_path=os.path.join(data_dir, "netlab.db"),
                data_dir=data_dir,
            )
        return StoragePaths(db_path=platform_db, data_dir=data_dir)

    legacy_db = os.path.join(app_dir, "netlab.db")

    platform_exists = os.path.isfile(platform_db)
    legacy_exists = os.path.isfile(legacy_db)

    if platform_exists and legacy_exists and (
        os.path.normcase(platform_db) != os.path.normcase(legacy_db)
    ):
        raise ValueError(
            "NetLab found databases in both the platform data directory "
            f"and the legacy application directory. Specify --db to choose "
            f"one explicitly. Platform database: {platform_db}; "
            f"legacy database: {legacy_db}"
        )

    if platform_exists:
        db_path = platform_db
    elif legacy_exists:
        db_path = legacy_db
    else:
        db_path = platform_db

    return StoragePaths(db_path=db_path, data_dir=data_dir)
