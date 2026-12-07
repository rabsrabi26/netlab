# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

from PyInstaller.utils.hooks import collect_all


PROJECT_ROOT = Path(SPECPATH).resolve().parents[1]

clr_loader_datas, clr_loader_binaries, clr_loader_hiddenimports = (
    collect_all("clr_loader")
)

web_root = PROJECT_ROOT / "netlab" / "web"

datas = [
    (
        str(file),
        str(Path("netlab/web") / file.relative_to(web_root).parent),
    )
    for file in web_root.rglob("*")
    if file.is_file() and file.suffix.lower() != ".bak"
]

oui_file = PROJECT_ROOT / "oui.csv"
if oui_file.is_file():
    datas.append((str(oui_file), "."))

datas.extend(clr_loader_datas)

hiddenimports = [
    "webview.platforms.edgechromium",
    "clr",
    "pythonnet",
    "clr_loader",
]
hiddenimports.extend(clr_loader_hiddenimports)

a = Analysis(
    [str(PROJECT_ROOT / "run.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=clr_loader_binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetLab",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="NetLab",
)
