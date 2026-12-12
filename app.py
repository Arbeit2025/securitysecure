#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securitysecure - PCセキュリティ監査ツール（読み取り専用）

自分の PC のセキュリティ状態を「点検」するための診断・監査スイート。
システム設定の変更・ファイルの削除は一切行わない読み取り専用ツール。
唯一の書き込みは、本ツール自身のデータ保存領域（data/）への
FIM ベースライン JSON の保存のみ。

目次
  Unit 000: 設定・共通ユーティリティ
  Unit 100: ハッシュチェッカー
  Unit 200: ファイル整合性監視（FIM）
  Unit 300: スタートアップ監査
  Unit 400: ポート・プロセス監査
  Unit 500: セキュリティ状態チェック
  Unit 600: レポート出力
  Unit 700: Web UI（ダッシュボード）
  Unit 800: 起動

起動方法: python app.py  （http://127.0.0.1:5000 を開く）
"""

import hashlib
import json
import os
import platform
import re
import socket
import subprocess
from datetime import datetime
from html import escape as html_escape
from pathlib import Path

from flask import Flask, Response, jsonify, render_template_string, request

# psutil は任意依存。未導入でも OS 標準コマンドへフォールバックする。
try:
    import psutil

    HAS_PSUTIL = True
except ImportError:  # pragma: no cover - 未導入環境でのみ到達
    psutil = None
    HAS_PSUTIL = False


# ============================================================
# Unit 000: 設定・共通ユーティリティ
# ============================================================

# ベースライン等の保存先。環境変数で変更可能（テストでも差し替える）。
DATA_DIR = Path(
    os.environ.get(
        "SECURITYSECURE_DATA_DIR",
        Path(__file__).resolve().parent / "data",
    )
)

# ベースライン名に使える文字（パス区切り等を禁止し、保存先の外に出ないようにする）
BASELINE_NAME_RE = re.compile(r"^[\w\- ]{1,64}$", re.UNICODE)


def now_iso():
    """現在時刻を ISO 8601 文字列で返す。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def run_command(args, timeout=20):
    """外部コマンドを読み取り専用で実行し、結果を辞書で返す（例外は投げない）。

    監査に必要な情報取得のみに使う。失敗しても「取得できなかった」ことを
    呼び出し側が正直に表示できるよう、error フィールドへ理由を入れる。
    """
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "error": None,
        }
    except FileNotFoundError:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"コマンドが見つかりません: {args[0]}",
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"タイムアウトしました（{timeout}秒）",
        }
    except Exception as exc:  # 想定外も「取得失敗」として返す
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc),
        }


# ============================================================
# Unit 100: ハッシュチェッカー
# ============================================================

HASH_ALGORITHMS = ("md5", "sha1", "sha256")


def hash_file(path):
    """ファイルの MD5 / SHA1 / SHA-256 を一括計算して返す。

    大きなファイルでもメモリを圧迫しないよう、チャンク単位で読み込む。
    """
    target = Path(path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"ファイルが存在しません: {target}")
    if not target.is_file():
        raise ValueError(f"ファイルではありません: {target}")

    hashers = {name: hashlib.new(name) for name in HASH_ALGORITHMS}
    size = 0
    with open(target, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 256)
            if not chunk:
                break
            size += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)

    return {
        "path": str(target),
        "name": target.name,
        "size": size,
        "hashes": {name: h.hexdigest() for name, h in hashers.items()},
    }


def _sha256_of(path):
    """SHA-256 のみを計算する（FIM 用の軽量版）。"""
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 256)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


# ============================================================
# Unit 200: ファイル整合性監視（FIM）
# ============================================================


def scan_directory(root):
    """ディレクトリ配下の全ファイルの SHA-256・サイズ・更新時刻を収集する。

    戻り値: {"root": str, "files": {相対パス: {...}}, "errors": [str]}
    シンボリックリンクは辿らない。読めないファイルは errors に記録する。
    """
    root_path = Path(root).expanduser()
    if not root_path.exists():
        raise FileNotFoundError(f"ディレクトリが存在しません: {root_path}")
    if not root_path.is_dir():
        raise ValueError(f"ディレクトリではありません: {root_path}")

    files = {}
    errors = []
    for path in sorted(root_path.rglob("*")):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            rel = path.relative_to(root_path).as_posix()
            files[rel] = {
                "sha256": _sha256_of(path),
                "size": stat.st_size,
                "mtime": int(stat.st_mtime),
            }
        except (OSError, PermissionError) as exc:
            errors.append(f"{path}: {exc}")
    return {"root": str(root_path), "files": files, "errors": errors}


def _baseline_path(name):
    """ベースライン名から保存先パスを返す。不正な名前は ValueError。"""
    if not name or not BASELINE_NAME_RE.match(name):
        raise ValueError(
            "ベースライン名は 1〜64 文字で、英数字・日本語・ハイフン・"
            "アンダースコア・スペースのみ使用できます"
        )
    return DATA_DIR / f"{name}.json"


def save_baseline(name, root):
    """ディレクトリを走査し、ベースラインとして JSON 保存する。"""
    if not name:
        name = Path(root).expanduser().name or "baseline"
    path = _baseline_path(name)  # 名前検証（不正なら例外）
    scan = scan_directory(root)
    baseline = {
        "name": name,
        "root": scan["root"],
        "created_at": now_iso(),
        "files": scan["files"],
    }
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(baseline, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return {
        "name": name,
        "root": scan["root"],
        "created_at": baseline["created_at"],
        "file_count": len(scan["files"]),
        "scan_errors": scan["errors"],
    }


def load_baseline(name):
    """保存済みベースラインを読み込む。無ければ None。"""
    path = _baseline_path(name)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def list_baselines():
    """保存済みベースラインの一覧（メタ情報のみ）を返す。"""
    results = []
    if not DATA_DIR.is_dir():
        return results
    for path in sorted(DATA_DIR.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            results.append(
                {
                    "name": data.get("name", path.stem),
                    "root": data.get("root", ""),
                    "created_at": data.get("created_at", ""),
                    "file_count": len(data.get("files", {})),
                }
            )
        except (OSError, json.JSONDecodeError):
            continue
    return results


def compare_scans(baseline_files, current_files):
    """ベースラインと現在の走査結果を比較し、変更・追加・削除を返す。"""
    changed = []
    added = []
    deleted = []
    for rel, cur in current_files.items():
        base = baseline_files.get(rel)
        if base is None:
            added.append(rel)
        elif base.get("sha256") != cur.get("sha256"):
            changed.append(
                {
                    "path": rel,
                    "baseline_sha256": base.get("sha256"),
                    "current_sha256": cur.get("sha256"),
                    "baseline_size": base.get("size"),
                    "current_size": cur.get("size"),
                }
            )
    for rel in baseline_files:
        if rel not in current_files:
            deleted.append(rel)
    return {
        "changed": changed,
        "added": added,
        "deleted": deleted,
        "summary": {
            "changed": len(changed),
            "added": len(added),
            "deleted": len(deleted),
        },
    }


def scan_and_compare(name):
    """保存済みベースラインと現在の状態を比較する。"""
    baseline = load_baseline(name)
    if baseline is None:
        raise FileNotFoundError(f"ベースラインが存在しません: {name}")
    current = scan_directory(baseline["root"])
    diff = compare_scans(baseline.get("files", {}), current["files"])
    return {
        "name": baseline["name"],
        "root": baseline["root"],
        "baseline_created_at": baseline.get("created_at", ""),
        "scanned_at": now_iso(),
        "current_file_count": len(current["files"]),
        "scan_errors": current["errors"],
        "diff": diff,
    }


# ============================================================
# Unit 300: スタートアップ監査
# ============================================================


def audit_startup():
    """OS に応じて自動起動項目を列挙する（読み取りのみ）。

    Windows: レジストリ Run / RunOnce キー + スタートアップフォルダ
    Linux  : ~/.config/autostart + ユーザー crontab + システム cron
    その他 : 対象外であることを正直に返す
    """
    system = platform.system()
    if system == "Windows":
        return _startup_windows()
    if system == "Linux":
        return _startup_linux()
    return {
        "os": system,
        "supported": False,
        "entries": [],
        "notes": [f"{system} はスタートアップ監査の対象外です"],
    }


def _startup_windows():
    import winreg  # Windows でのみ import できる

    entries = []
    notes = []
    run_keys = [
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "レジストリ Run（現在のユーザー）",
        ),
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "レジストリ RunOnce（現在のユーザー）",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "レジストリ Run（全ユーザー）",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "レジストリ RunOnce（全ユーザー）",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "レジストリ Run（全ユーザー・32bit）",
        ),
    ]
    for hive, subkey, label in run_keys:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    entries.append(
                        {
                            "source": label,
                            "name": name,
                            "detail": str(value),
                            "enabled": True,
                            "location": subkey,
                        }
                    )
                    index += 1
        except OSError:
            notes.append(f"{label} は存在しません")

    folders = [
        (
            "スタートアップフォルダ（現在のユーザー）",
            os.path.expandvars(
                r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
            ),
        ),
        (
            "スタートアップフォルダ（全ユーザー）",
            os.path.expandvars(
                r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"
            ),
        ),
    ]
    for label, folder in folders:
        folder_path = Path(folder)
        if not folder_path.is_dir():
            notes.append(f"{label} は存在しません")
            continue
        for item in sorted(folder_path.iterdir()):
            if item.name.lower() == "desktop.ini":
                continue
            entries.append(
                {
                    "source": label,
                    "name": item.name,
                    "detail": str(item),
                    "enabled": True,
                    "location": str(folder_path),
                }
            )
    return {
        "os": "Windows",
        "supported": True,
        "entries": entries,
        "notes": notes,
    }


def _parse_desktop_entry(path):
    """.desktop ファイルから Name / Exec / Hidden を取り出す。"""
    name = ""
    exec_cmd = ""
    hidden = False
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Name=") and not name:
                name = line[len("Name="):].strip()
            elif line.startswith("Exec=") and not exec_cmd:
                exec_cmd = line[len("Exec="):].strip()
            elif line.startswith("Hidden=true"):
                hidden = True
    except OSError:
        pass
    return name, exec_cmd, hidden


def _parse_crontab_lines(text, source, with_user=False):
    """crontab のテキストを行ごとに監査エントリへ変換する。"""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # 環境変数の代入行（例: PATH=...）はジョブではないので除外
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            continue
        if line.startswith("@"):
            parts = line.split(None, 1)
            schedule = parts[0]
            command = parts[1] if len(parts) > 1 else ""
            entries.append(
                {
                    "source": source,
                    "name": schedule,
                    "detail": command,
                    "enabled": True,
                    "location": source,
                }
            )
            continue
        fields = 7 if with_user else 6
        parts = line.split(None, fields - 1)
        if len(parts) < fields:
            continue
        schedule = " ".join(parts[:5])
        if with_user:
            detail = f"user={parts[5]}  {parts[6]}"
        else:
            detail = parts[5]
        entries.append(
            {
                "source": source,
                "name": schedule,
                "detail": detail,
                "enabled": True,
                "location": source,
            }
        )
    return entries


def _startup_linux():
    entries = []
    notes = []

    autostart_dir = Path.home() / ".config" / "autostart"
    if autostart_dir.is_dir():
        for desktop_file in sorted(autostart_dir.glob("*.desktop")):
            name, exec_cmd, hidden = _parse_desktop_entry(desktop_file)
            entries.append(
                {
                    "source": "autostart（~/.config/autostart）",
                    "name": name or desktop_file.stem,
                    "detail": exec_cmd,
                    "enabled": not hidden,
                    "location": str(desktop_file),
                }
            )
    else:
        notes.append("~/.config/autostart は存在しません")

    result = run_command(["crontab", "-l"])
    if result["ok"]:
        entries.extend(
            _parse_crontab_lines(result["stdout"], "crontab（ユーザー）")
        )
    elif "no crontab" in (result["stderr"] + result["stdout"]).lower():
        notes.append("ユーザー crontab は未設定です")
    else:
        notes.append(
            "ユーザー crontab を取得できませんでした: "
            + (result["error"] or result["stderr"].strip())
        )

    etc_crontab = Path("/etc/crontab")
    if etc_crontab.is_file():
        try:
            entries.extend(
                _parse_crontab_lines(
                    etc_crontab.read_text(encoding="utf-8", errors="replace"),
                    "crontab（システム /etc/crontab）",
                    with_user=True,
                )
            )
        except OSError:
            notes.append("/etc/crontab を読めませんでした")

    cron_d = Path("/etc/cron.d")
    if cron_d.is_dir():
        for item in sorted(cron_d.iterdir()):
            if item.is_file():
                entries.append(
                    {
                        "source": "cron.d（/etc/cron.d）",
                        "name": item.name,
                        "detail": "（cron.d 内のファイル）",
                        "enabled": True,
                        "location": str(item),
                    }
                )

    return {
        "os": "Linux",
        "supported": True,
        "entries": entries,
        "notes": notes,
    }


# ============================================================
# Unit 400: ポート・プロセス監査
# ============================================================


def audit_ports():
    """リスニングポートと所有プロセスの一覧を返す（読み取りのみ）。

    psutil があれば優先し、無ければ OS 標準コマンドへフォールバックする。
    """
    if HAS_PSUTIL:
        return _ports_psutil()
    system = platform.system()
    if system == "Linux":
        return _ports_ss()
    if system == "Windows":
        return _ports_netstat()
    return {
        "os": system,
        "supported": False,
        "method": None,
        "entries": [],
        "notes": [f"{system} はポート監査の対象外です"],
    }


def _ports_psutil():
    entries = []
    notes = []
    seen = set()
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception as exc:
        return {
            "os": platform.system(),
            "supported": True,
            "method": "psutil",
            "entries": [],
            "notes": [f"psutil で接続情報を取得できませんでした: {exc}"],
        }
    for conn in connections:
        if not conn.laddr:
            continue
        is_tcp = conn.type == socket.SOCK_STREAM
        if is_tcp:
            if conn.status != psutil.CONN_LISTEN:
                continue
        else:
            # UDP は「待ち受け」に相当するものだけを対象とする
            if conn.status not in (psutil.CONN_NONE, psutil.CONN_LISTEN):
                continue
        key = (
            "TCP" if is_tcp else "UDP",
            conn.laddr.ip,
            conn.laddr.port,
            conn.pid,
        )
        if key in seen:
            continue
        seen.add(key)
        process_name = ""
        if conn.pid:
            try:
                process_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = "取得不可"
        entries.append(
            {
                "protocol": key[0],
                "local_address": conn.laddr.ip,
                "port": conn.laddr.port,
                "pid": conn.pid,
                "process": process_name or "取得不可",
            }
        )
    entries.sort(key=lambda e: (e["port"], e["protocol"]))
    return {
        "os": platform.system(),
        "supported": True,
        "method": "psutil",
        "entries": entries,
        "notes": notes,
    }


def parse_ss_output(text):
    """`ss -tulnp` の出力を監査エントリへ変換する（テスト可能な純関数）。"""
    entries = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        netid = parts[0].lower()
        if netid not in ("tcp", "udp"):
            continue
        local = parts[4]
        address, _, port = local.rpartition(":")
        pid = None
        process = "取得不可（権限不足の可能性）"
        match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if match:
            process = match.group(1)
            pid = int(match.group(2))
        entries.append(
            {
                "protocol": netid.upper(),
                "local_address": address.strip("[]"),
                "port": int(port) if port.isdigit() else port,
                "pid": pid,
                "process": process,
            }
        )
    return entries


def _ports_ss():
    result = run_command(["ss", "-tulnp"])
    if not result["ok"] and not result["stdout"]:
        return {
            "os": "Linux",
            "supported": True,
            "method": "ss",
            "entries": [],
            "notes": [
                "ss コマンドで情報を取得できませんでした: "
                + (result["error"] or result["stderr"].strip())
            ],
        }
    entries = parse_ss_output(result["stdout"])
    entries.sort(key=lambda e: (e["port"] if isinstance(e["port"], int) else 0))
    return {
        "os": "Linux",
        "supported": True,
        "method": "ss",
        "entries": entries,
        "notes": [],
    }


def parse_netstat_output(text):
    """Windows `netstat -ano` の出力を監査エントリへ変換する（純関数）。"""
    entries = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in ("TCP", "UDP"):
            continue
        proto = parts[0].upper()
        if proto == "TCP":
            if len(parts) < 5 or parts[3].upper() != "LISTENING":
                continue
            local, pid_text = parts[1], parts[4]
        else:  # UDP には状態列が無い
            local, pid_text = parts[1], parts[3]
        address, _, port = local.rpartition(":")
        entries.append(
            {
                "protocol": proto,
                "local_address": address.strip("[]"),
                "port": int(port) if port.isdigit() else port,
                "pid": int(pid_text) if pid_text.isdigit() else pid_text,
                "process": "",
            }
        )
    return entries


def _ports_netstat():
    result = run_command(["netstat", "-ano"])
    if not result["ok"] and not result["stdout"]:
        return {
            "os": "Windows",
            "supported": True,
            "method": "netstat",
            "entries": [],
            "notes": [
                "netstat で情報を取得できませんでした: "
                + (result["error"] or result["stderr"].strip())
            ],
        }
    entries = parse_netstat_output(result["stdout"])

    # PID → プロセス名の対応付け（取れなければ「取得不可」のまま正直に残す）
    name_by_pid = {}
    tasklist = run_command(["tasklist", "/FO", "CSV", "/NH"])
    if tasklist["ok"]:
        for line in tasklist["stdout"].splitlines():
            cells = [c.strip().strip('"') for c in line.split('","')]
            if len(cells) >= 2 and cells[1].isdigit():
                name_by_pid[int(cells[1])] = cells[0]
    for entry in entries:
        entry["process"] = name_by_pid.get(entry["pid"], "取得不可")
    entries.sort(key=lambda e: (e["port"] if isinstance(e["port"], int) else 0))
    return {
        "os": "Windows",
        "supported": True,
        "method": "netstat",
        "entries": entries,
        "notes": [],
    }


# ============================================================
# Unit 500: セキュリティ状態チェック
# ============================================================


def security_status():
    """OS 情報・ファイアウォール・Defender の状態をまとめて返す。

    取得できない項目は「取得不可」として返し、あることにしない。
    """
    return {
        "checked_at": now_iso(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "hostname": socket.gethostname(),
            "python": platform.python_version(),
        },
        "firewall": _firewall_status(),
        "defender": _defender_status(),
    }


def _firewall_status():
    system = platform.system()
    if system == "Windows":
        return _firewall_windows()
    if system == "Linux":
        return _firewall_linux()
    return {
        "supported": False,
        "available": False,
        "profiles": [],
        "notes": [f"{system} はファイアウォール状態チェックの対象外です"],
    }


def _firewall_windows():
    result = run_command(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if not result["ok"]:
        return {
            "supported": True,
            "available": False,
            "profiles": [],
            "notes": [
                "netsh でファイアウォール状態を取得できませんでした: "
                + (result["error"] or result["stderr"].strip())
            ],
        }
    profiles = []
    pattern = re.compile(
        r"(\w+) Profile Settings:.*?State\s+(ON|OFF)",
        re.IGNORECASE | re.DOTALL,
    )
    for match in pattern.finditer(result["stdout"]):
        profiles.append(
            {"name": match.group(1), "enabled": match.group(2).upper() == "ON"}
        )
    if not profiles:
        return {
            "supported": True,
            "available": False,
            "profiles": [],
            "notes": ["netsh の出力を解釈できませんでした"],
        }
    return {
        "supported": True,
        "available": True,
        "profiles": profiles,
        "notes": [],
    }


def _firewall_linux():
    profiles = []
    notes = []

    ufw = run_command(["ufw", "status"])
    ufw_text = (ufw["stdout"] + ufw["stderr"]).strip()
    if "Status: active" in ufw_text:
        profiles.append({"name": "ufw", "enabled": True})
    elif "Status: inactive" in ufw_text:
        profiles.append({"name": "ufw", "enabled": False})
    elif ufw["error"]:
        notes.append(f"ufw: {ufw['error']}")
    elif ufw_text:
        notes.append(f"ufw の状態を判定できませんでした（要 root の可能性）: {ufw_text[:120]}")

    firewalld = run_command(["firewall-cmd", "--state"])
    fw_text = (firewalld["stdout"] + firewalld["stderr"]).strip()
    if fw_text.startswith("running"):
        profiles.append({"name": "firewalld", "enabled": True})
    elif "not running" in fw_text:
        profiles.append({"name": "firewalld", "enabled": False})
    elif firewalld["error"]:
        notes.append(f"firewalld: {firewalld['error']}")

    if not profiles:
        notes.append(
            "ufw / firewalld の状態を取得できませんでした"
            "（未導入、または権限不足の可能性があります）"
        )
    return {
        "supported": True,
        "available": bool(profiles),
        "profiles": profiles,
        "notes": notes,
    }


def _defender_status():
    system = platform.system()
    if system != "Windows":
        return {
            "supported": False,
            "available": False,
            "details": {},
            "notes": ["Windows Defender は Windows 環境でのみ取得します"],
        }
    command = (
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,"
        "RealTimeProtectionEnabled,BehaviorMonitorEnabled,"
        "AntivirusSignatureLastUpdated | ConvertTo-Json"
    )
    result = run_command(
        ["powershell", "-NoProfile", "-Command", command], timeout=30
    )
    if not result["ok"] or not result["stdout"].strip():
        return {
            "supported": True,
            "available": False,
            "details": {},
            "notes": [
                "Windows Defender の状態を取得できませんでした: "
                + (result["error"] or result["stderr"].strip() or "出力なし")
            ],
        }
    try:
        details = json.loads(result["stdout"])
    except json.JSONDecodeError:
        return {
            "supported": True,
            "available": False,
            "details": {},
            "notes": ["Windows Defender の出力を解釈できませんでした"],
        }
    return {
        "supported": True,
        "available": True,
        "details": details,
        "notes": [],
    }


# ============================================================
# Unit 600: レポート出力
# ============================================================


def build_report():
    """全監査をまとめたレポート辞書を構築する（ダウンロード用）。"""
    report = {
        "tool": "securitysecure",
        "generated_at": now_iso(),
        "security_status": security_status(),
        "startup": audit_startup(),
        "ports": audit_ports(),
        "fim": {"baselines": []},
    }
    for meta in list_baselines():
        try:
            diff = scan_and_compare(meta["name"])
        except (FileNotFoundError, ValueError) as exc:
            diff = {"error": str(exc)}
        report["fim"]["baselines"].append({"meta": meta, "result": diff})
    return report


def _report_table(rows):
    """(見出し, 値) のリストを HTML テーブル文字列にする。"""
    body = "".join(
        f"<tr><th>{html_escape(str(k))}</th><td>{html_escape(str(v))}</td></tr>"
        for k, v in rows
    )
    return f"<table>{body}</table>"


def _report_list_table(headers, rows):
    """見出し行つきの HTML テーブル文字列にする。"""
    head = "".join(f"<th>{html_escape(str(h))}</th>" for h in headers)
    body = ""
    for row in rows:
        cells = "".join(f"<td>{html_escape(str(c))}</td>" for c in row)
        body += f"<tr>{cells}</tr>"
    return f"<table><tr>{head}</tr>{body}</table>"


def report_html(report):
    """レポート辞書を単体の HTML 文字列へ変換する（ダウンロード用）。"""
    status = report.get("security_status", {})
    os_info = status.get("os", {})
    firewall = status.get("firewall", {})
    defender = status.get("defender", {})
    startup = report.get("startup", {})
    ports = report.get("ports", {})

    fw_rows = [
        (p.get("name", ""), "有効" if p.get("enabled") else "無効")
        for p in firewall.get("profiles", [])
    ] or [("状態", "取得不可")]
    fw_rows += [("注記", n) for n in firewall.get("notes", [])]

    if defender.get("available"):
        defender_rows = [
            (k, v) for k, v in defender.get("details", {}).items()
        ]
    elif defender.get("supported"):
        defender_rows = [("状態", "取得不可")] + [
            ("注記", n) for n in defender.get("notes", [])
        ]
    else:
        defender_rows = [("状態", "対象外（Windows 専用）")]

    startup_rows = [
        (e.get("source", ""), e.get("name", ""), e.get("detail", ""))
        for e in startup.get("entries", [])
    ]
    port_rows = [
        (
            e.get("protocol", ""),
            f"{e.get('local_address', '')}:{e.get('port', '')}",
            e.get("pid", ""),
            e.get("process", ""),
        )
        for e in ports.get("entries", [])
    ]

    fim_sections = ""
    for item in report.get("fim", {}).get("baselines", []):
        meta = item.get("meta", {})
        result = item.get("result", {})
        diff = result.get("diff", {})
        summary = diff.get("summary", {})
        fim_sections += (
            f"<h3>{html_escape(str(meta.get('name', '')))}"
            f"（対象: {html_escape(str(meta.get('root', '')))}）</h3>"
        )
        if "error" in result:
            fim_sections += f"<p>エラー: {html_escape(str(result['error']))}</p>"
            continue
        fim_sections += _report_table(
            [
                ("変更", summary.get("changed", 0)),
                ("追加", summary.get("added", 0)),
                ("削除", summary.get("deleted", 0)),
            ]
        )
        detail_rows = (
            [("変更", c.get("path", "")) for c in diff.get("changed", [])]
            + [("追加", p) for p in diff.get("added", [])]
            + [("削除", p) for p in diff.get("deleted", [])]
        )
        if detail_rows:
            fim_sections += _report_list_table(["種別", "パス"], detail_rows)
    if not fim_sections:
        fim_sections = "<p>保存済みベースラインはありません。</p>"

    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>securitysecure 監査レポート</title>
<style>
body {{ font-family: sans-serif; margin: 2em; color: #1f2937; }}
table {{ border-collapse: collapse; margin: 0.5em 0 1.5em; }}
th, td {{ border: 1px solid #cbd5e1; padding: 4px 10px; text-align: left;
  font-size: 14px; word-break: break-all; }}
th {{ background: #eef2ff; }}
h1, h2 {{ color: #1e3a8a; }}
</style>
</head>
<body>
<h1>securitysecure 監査レポート</h1>
<p>生成日時: {html_escape(str(report.get('generated_at', '')))}</p>

<h2>OS 情報</h2>
{_report_table(list(os_info.items()))}

<h2>ファイアウォール</h2>
{_report_table(fw_rows)}

<h2>Windows Defender</h2>
{_report_table(defender_rows)}

<h2>スタートアップ監査（{len(startup_rows)} 件）</h2>
{_report_list_table(["種別", "名前", "詳細"], startup_rows)}

<h2>ポート・プロセス監査（{len(port_rows)} 件）</h2>
{_report_list_table(["プロトコル", "アドレス:ポート", "PID", "プロセス"], port_rows)}

<h2>ファイル整合性監視（FIM）</h2>
{fim_sections}

</body>
</html>
"""


# ============================================================
# Unit 700: Web UI（ダッシュボード）
# ============================================================

app = Flask(__name__)

CSS = """
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px;
  font-family: "Hiragino Kaku Gothic ProN", "Yu Gothic", Meiryo, sans-serif;
  background: #f1f5f9; color: #1f2937;
}
header { max-width: 960px; margin: 0 auto 16px; }
h1 { font-size: 24px; color: #1e3a8a; margin: 0 0 4px; }
.subtitle { color: #64748b; font-size: 13px; margin: 0; }
main { max-width: 960px; margin: 0 auto; }
.card {
  background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px;
  padding: 16px 20px; margin-bottom: 16px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.06);
}
.card h2 { font-size: 17px; margin: 0 0 8px; color: #1e3a8a; }
.card p.desc { font-size: 13px; color: #64748b; margin: 0 0 12px; }
button {
  background: #2563eb; color: #fff; border: none; border-radius: 8px;
  padding: 8px 16px; font-size: 14px; cursor: pointer; margin-right: 8px;
}
button:hover { background: #1d4ed8; }
button.secondary { background: #e2e8f0; color: #1f2937; }
button.secondary:hover { background: #cbd5e1; }
input[type="text"] {
  padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 8px;
  font-size: 14px; width: 100%; margin-bottom: 8px;
}
table { border-collapse: collapse; width: 100%; margin-top: 10px; }
th, td {
  border: 1px solid #e2e8f0; padding: 5px 8px; font-size: 13px;
  text-align: left; word-break: break-all; vertical-align: top;
}
th { background: #eef2ff; white-space: nowrap; }
.result { margin-top: 10px; overflow-x: auto; }
.note { font-size: 12px; color: #b45309; margin: 4px 0; }
.error { font-size: 13px; color: #b91c1c; margin: 4px 0; }
.ok { font-size: 13px; color: #15803d; margin: 4px 0; }
.badge {
  display: inline-block; padding: 1px 8px; border-radius: 999px;
  font-size: 12px; background: #e0e7ff; color: #3730a3;
}
.badge.bad { background: #fee2e2; color: #991b1b; }
.hash { font-family: monospace; font-size: 12px; }
"""

JS = """
function esc(s) {
  return String(s === null || s === undefined ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function fetchJson(url, options) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || ("HTTP " + res.status));
  }
  return data;
}

function tableHtml(headers, rows) {
  let html = "<table><tr>" + headers.map(h => "<th>" + esc(h) + "</th>").join("") + "</tr>";
  for (const row of rows) {
    html += "<tr>" + row.map(c => "<td>" + esc(c) + "</td>").join("") + "</tr>";
  }
  return html + "</table>";
}

function notesHtml(notes) {
  return (notes || []).map(n => '<p class="note">※ ' + esc(n) + "</p>").join("");
}

function setResult(id, html) {
  document.getElementById(id).innerHTML = html;
}

async function runStatus() {
  setResult("status-result", "<p>取得中...</p>");
  try {
    const d = await fetchJson("/api/status");
    const os = d.os || {};
    let html = tableHtml(["項目", "値"], [
      ["OS", os.system + " " + os.release],
      ["バージョン", os.version],
      ["マシン", os.machine],
      ["ホスト名", os.hostname],
      ["チェック日時", d.checked_at],
    ]);
    const fw = d.firewall || {};
    html += "<h3>ファイアウォール</h3>";
    if (fw.available) {
      html += tableHtml(["対象", "状態"],
        fw.profiles.map(p => [p.name, p.enabled ? "有効" : "無効"]));
    } else {
      html += '<p class="error">状態を取得できませんでした</p>';
    }
    html += notesHtml(fw.notes);
    const def = d.defender || {};
    html += "<h3>Windows Defender</h3>";
    if (def.available) {
      html += tableHtml(["項目", "値"],
        Object.entries(def.details || {}).map(([k, v]) => [k, String(v)]));
    } else if (def.supported) {
      html += '<p class="error">状態を取得できませんでした</p>';
    } else {
      html += "<p>対象外（Windows 専用）</p>";
    }
    html += notesHtml(def.notes);
    setResult("status-result", html);
  } catch (e) {
    setResult("status-result", '<p class="error">' + esc(e.message) + "</p>");
  }
}

async function runStartup() {
  setResult("startup-result", "<p>取得中...</p>");
  try {
    const d = await fetchJson("/api/startup");
    if (!d.supported) {
      setResult("startup-result", notesHtml(d.notes) || "<p>対象外です</p>");
      return;
    }
    let html = "<p>" + d.entries.length + " 件の自動起動項目が見つかりました</p>";
    html += tableHtml(["種別", "名前", "詳細", "有効"],
      d.entries.map(e => [e.source, e.name, e.detail, e.enabled ? "有効" : "無効"]));
    html += notesHtml(d.notes);
    setResult("startup-result", html);
  } catch (e) {
    setResult("startup-result", '<p class="error">' + esc(e.message) + "</p>");
  }
}

async function runPorts() {
  setResult("ports-result", "<p>取得中...</p>");
  try {
    const d = await fetchJson("/api/ports");
    if (!d.supported) {
      setResult("ports-result", notesHtml(d.notes) || "<p>対象外です</p>");
      return;
    }
    let html = "<p>取得方法: " + esc(d.method || "") + " / "
      + d.entries.length + " 件の待ち受けポートが見つかりました</p>";
    html += tableHtml(["プロトコル", "アドレス", "ポート", "PID", "プロセス"],
      d.entries.map(e => [e.protocol, e.local_address, e.port,
        e.pid === null ? "" : e.pid, e.process]));
    html += notesHtml(d.notes);
    setResult("ports-result", html);
  } catch (e) {
    setResult("ports-result", '<p class="error">' + esc(e.message) + "</p>");
  }
}

async function runHash() {
  const path = document.getElementById("hash-path").value.trim();
  setResult("hash-result", "<p>計算中...</p>");
  try {
    const d = await fetchJson("/api/hash", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({path: path}),
    });
    let html = "<p>" + esc(d.name) + "（" + d.size + " バイト）</p>";
    html += "<table><tr><th>アルゴリズム</th><th>ハッシュ値</th></tr>";
    for (const [k, v] of Object.entries(d.hashes)) {
      html += "<tr><td>" + esc(k.toUpperCase())
        + '</td><td><span class="hash">' + esc(v) + "</span></td></tr>";
    }
    html += "</table>";
    setResult("hash-result", html);
  } catch (e) {
    setResult("hash-result", '<p class="error">' + esc(e.message) + "</p>");
  }
}

async function refreshBaselines() {
  try {
    const d = await fetchJson("/api/fim/baselines");
    const sel = document.getElementById("fim-select");
    sel.innerHTML = "";
    for (const b of d.baselines) {
      const opt = document.createElement("option");
      opt.value = b.name;
      opt.textContent = b.name + "（" + b.file_count + " ファイル / "
        + b.created_at + "）";
      sel.appendChild(opt);
    }
    if (d.baselines.length === 0) {
      const opt = document.createElement("option");
      opt.textContent = "（保存済みベースラインなし）";
      opt.value = "";
      sel.appendChild(opt);
    }
  } catch (e) {
    // 一覧取得の失敗は静かに無視（他の操作で改めて分かるため）
  }
}

async function createBaseline() {
  const dir = document.getElementById("fim-dir").value.trim();
  const name = document.getElementById("fim-name").value.trim();
  setResult("fim-result", "<p>走査中...</p>");
  try {
    const d = await fetchJson("/api/fim/baseline", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({directory: dir, name: name}),
    });
    let html = '<p class="ok">ベースライン「' + esc(d.name) + "」を作成しました（"
      + d.file_count + " ファイル）</p>";
    html += notesHtml(d.scan_errors);
    setResult("fim-result", html);
    document.getElementById("fim-name").value = d.name;
    await refreshBaselines();
  } catch (e) {
    setResult("fim-result", '<p class="error">' + esc(e.message) + "</p>");
  }
}

async function scanFim() {
  const name = document.getElementById("fim-select").value;
  if (!name) {
    setResult("fim-result", '<p class="error">ベースラインが選択されていません</p>');
    return;
  }
  setResult("fim-result", "<p>比較中...</p>");
  try {
    const d = await fetchJson("/api/fim/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name: name}),
    });
    const diff = d.diff;
    const s = diff.summary;
    let html = "<p>変更 <span class='badge" + (s.changed ? " bad" : "") + "'>"
      + s.changed + "</span> 追加 <span class='badge" + (s.added ? " bad" : "")
      + "'>" + s.added + "</span> 削除 <span class='badge" + (s.deleted ? " bad" : "")
      + "'>" + s.deleted + "</span></p>";
    const rows = []
      .concat(diff.changed.map(c => ["変更", c.path]))
      .concat(diff.added.map(p => ["追加", p]))
      .concat(diff.deleted.map(p => ["削除", p]));
    if (rows.length) {
      html += tableHtml(["種別", "パス"], rows);
    } else {
      html += '<p class="ok">ベースラインからの差分はありません</p>';
    }
    html += notesHtml(d.scan_errors);
    setResult("fim-result", html);
  } catch (e) {
    setResult("fim-result", '<p class="error">' + esc(e.message) + "</p>');
  }
}

document.addEventListener("DOMContentLoaded", refreshBaselines);
"""

INDEX_TEMPLATE = """<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>securitysecure - PCセキュリティ監査</title>
<style>{{ css|safe }}</style>
</head>
<body>
<header>
  <h1>securitysecure</h1>
  <p class="subtitle">PCセキュリティ監査ツール（読み取り専用：設定変更・削除は行いません）</p>
</header>
<main>

  <section class="card">
    <h2>セキュリティ状態</h2>
    <p class="desc">OS 情報、ファイアウォール、Windows Defender の状態を確認します。</p>
    <button onclick="runStatus()">状態チェックを実行</button>
    <div class="result" id="status-result"></div>
  </section>

  <section class="card">
    <h2>スタートアップ監査</h2>
    <p class="desc">OS 起動時に自動実行される項目を列挙します。</p>
    <button onclick="runStartup()">スタートアップを監査</button>
    <div class="result" id="startup-result"></div>
  </section>

  <section class="card">
    <h2>ポート・プロセス監査</h2>
    <p class="desc">待ち受けポートと、その所有プロセスを一覧します。</p>
    <button onclick="runPorts()">ポートを監査</button>
    <div class="result" id="ports-result"></div>
  </section>

  <section class="card">
    <h2>ハッシュチェッカー</h2>
    <p class="desc">ファイルの MD5 / SHA1 / SHA-256 を計算します（この PC 上のファイルパスを指定）。</p>
    <input type="text" id="hash-path" placeholder="例: /home/user/file.zip">
    <button onclick="runHash()">ハッシュを計算</button>
    <div class="result" id="hash-result"></div>
  </section>

  <section class="card">
    <h2>ファイル整合性監視（FIM）</h2>
    <p class="desc">ディレクトリのハッシュ一覧（ベースライン）を保存し、後日の再スキャンで変更・追加・削除を検出します。</p>
    <input type="text" id="fim-dir" placeholder="対象ディレクトリ（例: /home/user/documents）">
    <input type="text" id="fim-name" placeholder="ベースライン名（空欄ならフォルダ名）">
    <button onclick="createBaseline()">ベースラインを作成</button>
    <div style="margin-top: 12px;">
      <select id="fim-select" style="padding: 8px; max-width: 100%;"></select>
      <button class="secondary" onclick="scanFim()">差分スキャン</button>
      <button class="secondary" onclick="refreshBaselines()">一覧を更新</button>
    </div>
    <div class="result" id="fim-result"></div>
  </section>

  <section class="card">
    <h2>レポート出力</h2>
    <p class="desc">全監査の結果をまとめたレポートをダウンロードします（実行時点の状態で再監査します）。</p>
    <a href="/api/report.json"><button>JSON レポート</button></a>
    <a href="/api/report.html"><button class="secondary">HTML レポート</button></a>
  </section>

</main>
<script>{{ script|safe }}</script>
</body>
</html>
"""


# ------------------------------------------------------------
# ルーティング
# ------------------------------------------------------------


def _json_error(exc, status):
    return jsonify({"error": str(exc)}), status


@app.get("/")
def index():
    return render_template_string(INDEX_TEMPLATE, css=CSS, script=JS)


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


@app.post("/api/hash")
def api_hash():
    payload = request.get_json(silent=True) or {}
    path = (payload.get("path") or "").strip()
    if not path:
        return _json_error(ValueError("ファイルパスを指定してください"), 400)
    try:
        return jsonify(hash_file(path))
    except FileNotFoundError as exc:
        return _json_error(exc, 404)
    except (ValueError, OSError) as exc:
        return _json_error(exc, 400)


@app.get("/api/startup")
def api_startup():
    return jsonify(audit_startup())


@app.get("/api/ports")
def api_ports():
    return jsonify(audit_ports())


@app.get("/api/status")
def api_status():
    return jsonify(security_status())


@app.get("/api/fim/baselines")
def api_fim_baselines():
    return jsonify({"baselines": list_baselines()})


@app.post("/api/fim/baseline")
def api_fim_create_baseline():
    payload = request.get_json(silent=True) or {}
    directory = (payload.get("directory") or "").strip()
    name = (payload.get("name") or "").strip()
    if not directory:
        return _json_error(ValueError("対象ディレクトリを指定してください"), 400)
    try:
        summary = save_baseline(name, directory)
    except FileNotFoundError as exc:
        return _json_error(exc, 404)
    except (ValueError, OSError) as exc:
        return _json_error(exc, 400)
    return jsonify(summary), 201


@app.post("/api/fim/scan")
def api_fim_scan():
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    if not name:
        return _json_error(ValueError("ベースライン名を指定してください"), 400)
    try:
        return jsonify(scan_and_compare(name))
    except FileNotFoundError as exc:
        return _json_error(exc, 404)
    except (ValueError, OSError) as exc:
        return _json_error(exc, 400)


@app.get("/api/report.json")
def api_report_json():
    report = build_report()
    return Response(
        json.dumps(report, ensure_ascii=False, indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=securitysecure-report.json"
        },
    )


@app.get("/api/report.html")
def api_report_html():
    report = build_report()
    return Response(
        report_html(report),
        mimetype="text/html",
        headers={
            "Content-Disposition": "attachment; filename=securitysecure-report.html"
        },
    )


# ============================================================
# Unit 800: 起動
# ============================================================

if __name__ == "__main__":
    # 監査対象は自分の PC の情報のため、既定ではローカルホストのみに bind する
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
