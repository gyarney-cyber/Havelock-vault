# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('docs', 'docs'), ('EULA.md', '.'), ('LICENSE', '.')]
binaries = []
hiddenimports = ['Foundation', 'pyotp', 'qrcode']
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('PIL')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=binaries,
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
    name='HAVELOCK Vault',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['/Users/godfredyarney/Documents/GENAI-ENGINEERING/python-development/python-password-manager/assets/havelock-vault.icns'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='HAVELOCK Vault',
)
app = BUNDLE(
    coll,
    name='HAVELOCK Vault.app',
    icon='/Users/godfredyarney/Documents/GENAI-ENGINEERING/python-development/python-password-manager/assets/havelock-vault.icns',
    bundle_identifier='com.gyarneymedia.havelockvault',
)
