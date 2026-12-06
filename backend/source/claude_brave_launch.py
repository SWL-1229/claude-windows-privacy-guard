from pathlib import Path
import ctypes
import os
import re
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'privacy-qa'))
import environment_lease as leases
import brave_browser_launch


def brave_file_version():
    executable = Path(os.environ['LOCALAPPDATA']) / 'BraveSoftware/Brave-Browser/Application/brave.exe'
    executable = leases.physical(executable, executable.parent)
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
         "$ErrorActionPreference='Stop'; (Get-Item -LiteralPath $env:CLAUDE_BRAVE_VERSION_FILE).VersionInfo.FileVersion"],
        env={**os.environ, 'CLAUDE_BRAVE_VERSION_FILE': str(executable)},
        capture_output=True, text=True, timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
    return version_text(result.stdout.strip()) if result.returncode == 0 else '未识别'


def version_text(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}', value):
        return value
    return '未识别'


def failure_message(code):
    if code in ('brave_updated_requires_revalidation', 'brave_runtime_hash_changed'):
        current = registered = '未识别'
        try:
            registered = version_text(leases.read_json(ROOT/'brave-runtime.json', ROOT).get('version'))
        except Exception:
            pass
        try:
            current = brave_file_version()
        except Exception:
            pass
        headline = ('Brave 已更新，当前版本与专用入口的登记版本不一致。'
                    if current != registered and '未识别' not in (current, registered) else
                    'Brave 安装文件与专用入口的登记信息不一致。')
        return (f'{headline}\n\n当前安装版本：{current}\n保护登记版本：{registered}\n\n'
                '请先关闭 Brave，双击桌面的【刷新 Claude 新版本保护】一键完成官方签名核验与适配，再从此入口启动。')
    return 'Brave 专用环境未通过核验：'+code+'。原 Edge 入口和登录资料保留；没有改用其他出口。'


if __name__=='__main__':
    try:brave_browser_launch.main(ROOT)
    except Exception as error:
        code=getattr(error,'code',None) or str(error)
        if not isinstance(code,str) or len(code)>100 or not all(c.isalnum() or c=='_' for c in code):code='protected_brave_start_failed'
        leases.atomic_json(ROOT/'brave-browser-last-failure.json',{'schema':1,'code':code,'at':time.time()})
        ctypes.windll.user32.MessageBoxW(None,failure_message(code),'Claude Brave 隐私环境',0x30)
