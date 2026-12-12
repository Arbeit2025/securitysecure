# -*- coding: utf-8 -*-
"""securitysecure のテスト。

- ハッシュ計算の正確さ（hashlib と一致すること）
- FIM: ベースライン作成 → ファイル変更・追加・削除 → 差分検出
- 主要エンドポイントの応答
- ss / netstat 出力パーサ（OS 非依存の純関数）

実行方法: python -m pytest tests/ -v
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as secapp


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(secapp, "DATA_DIR", tmp_path / "data")
    secapp.app.config.update(TESTING=True)
    with secapp.app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def sample_dir(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "a.txt").write_text("hello", encoding="utf-8")
    (root / "b.txt").write_text("world", encoding="utf-8")
    sub = root / "sub"
    sub.mkdir()
    (sub / "c.txt").write_text("nested", encoding="utf-8")
    return root


# ------------------------------------------------------------
# ハッシュチェッカー
# ------------------------------------------------------------


def test_hash_file_matches_hashlib(tmp_path):
    target = tmp_path / "data.bin"
    payload = b"securitysecure test payload" * 100
    target.write_bytes(payload)

    result = secapp.hash_file(target)

    assert result["size"] == len(payload)
    assert result["hashes"]["md5"] == hashlib.md5(payload).hexdigest()
    assert result["hashes"]["sha1"] == hashlib.sha1(payload).hexdigest()
    assert result["hashes"]["sha256"] == hashlib.sha256(payload).hexdigest()


def test_hash_file_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        secapp.hash_file(tmp_path / "no-such-file")


# ------------------------------------------------------------
# FIM（ファイル整合性監視）
# ------------------------------------------------------------


def test_fim_detects_change_add_delete(tmp_path, monkeypatch, sample_dir):
    monkeypatch.setattr(secapp, "DATA_DIR", tmp_path / "data")

    summary = secapp.save_baseline("test-base", sample_dir)
    assert summary["file_count"] == 3

    # 変更・追加・削除を行う
    (sample_dir / "a.txt").write_text("hello CHANGED", encoding="utf-8")
    (sample_dir / "new.txt").write_text("new file", encoding="utf-8")
    (sample_dir / "b.txt").unlink()

    result = secapp.scan_and_compare("test-base")
    diff = result["diff"]

    changed_paths = [c["path"] for c in diff["changed"]]
    assert changed_paths == ["a.txt"]
    assert diff["added"] == ["new.txt"]
    assert diff["deleted"] == ["b.txt"]
    assert diff["summary"] == {"changed": 1, "added": 1, "deleted": 1}


def test_fim_no_diff(tmp_path, monkeypatch, sample_dir):
    monkeypatch.setattr(secapp, "DATA_DIR", tmp_path / "data")
    secapp.save_baseline("clean", sample_dir)
    result = secapp.scan_and_compare("clean")
    assert result["diff"]["summary"] == {"changed": 0, "added": 0, "deleted": 0}


def test_fim_invalid_baseline_name(tmp_path, monkeypatch, sample_dir):
    monkeypatch.setattr(secapp, "DATA_DIR", tmp_path / "data")
    with pytest.raises(ValueError):
        secapp.save_baseline("../escape", sample_dir)


# ------------------------------------------------------------
# パーサ（純関数）
# ------------------------------------------------------------


def test_parse_ss_output():
    sample = (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'tcp   LISTEN 0      4096   127.0.0.1:5000     0.0.0.0:*         users:(("python3",pid=1234,fd=3))\n'
        "udp   UNCONN 0      0      0.0.0.0:53         0.0.0.0:*\n"
    )
    entries = secapp.parse_ss_output(sample)
    assert len(entries) == 2
    assert entries[0]["protocol"] == "TCP"
    assert entries[0]["port"] == 5000
    assert entries[0]["pid"] == 1234
    assert entries[0]["process"] == "python3"
    assert entries[1]["protocol"] == "UDP"
    assert entries[1]["pid"] is None


def test_parse_netstat_output():
    sample = (
        "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1100\n"
        "  TCP    192.168.0.2:49152      93.184.216.34:443      ESTABLISHED     2200\n"
        "  UDP    0.0.0.0:500            *:*                                    1300\n"
    )
    entries = secapp.parse_netstat_output(sample)
    # LISTENING の TCP と UDP のみが対象（ESTABLISHED は除外）
    assert len(entries) == 2
    assert entries[0]["port"] == 135
    assert entries[0]["pid"] == 1100
    assert entries[1]["protocol"] == "UDP"
    assert entries[1]["pid"] == 1300


# ------------------------------------------------------------
# エンドポイント
# ------------------------------------------------------------


def test_index_and_healthz(client):
    assert client.get("/healthz").status_code == 200
    res = client.get("/")
    assert res.status_code == 200
    body = res.get_data(as_text=True)
    assert "securitysecure" in body
    # CSS / JS がエスケープされずに埋め込まれていること（過去の事故対策）
    assert "box-sizing: border-box" in body
    assert "&#34;" not in body
    assert "&#39;" not in body


def test_status_endpoint(client):
    res = client.get("/api/status")
    assert res.status_code == 200
    data = res.get_json()
    assert data["os"]["system"]
    assert "firewall" in data
    assert "defender" in data


def test_startup_endpoint(client):
    res = client.get("/api/startup")
    assert res.status_code == 200
    data = res.get_json()
    assert "supported" in data
    assert "entries" in data


def test_ports_endpoint(client):
    res = client.get("/api/ports")
    assert res.status_code == 200
    data = res.get_json()
    assert "entries" in data


def test_hash_endpoint(client, tmp_path):
    target = tmp_path / "x.txt"
    target.write_bytes(b"abc")
    res = client.post("/api/hash", json={"path": str(target)})
    assert res.status_code == 200
    data = res.get_json()
    assert data["hashes"]["sha256"] == hashlib.sha256(b"abc").hexdigest()

    res = client.post("/api/hash", json={"path": str(tmp_path / "missing")})
    assert res.status_code == 404

    res = client.post("/api/hash", json={})
    assert res.status_code == 400


def test_fim_api_flow(client, sample_dir):
    res = client.post(
        "/api/fim/baseline",
        json={"directory": str(sample_dir), "name": "api-base"},
    )
    assert res.status_code == 201
    assert res.get_json()["file_count"] == 3

    res = client.get("/api/fim/baselines")
    assert res.status_code == 200
    names = [b["name"] for b in res.get_json()["baselines"]]
    assert names == ["api-base"]

    (sample_dir / "a.txt").write_text("tampered", encoding="utf-8")
    res = client.post("/api/fim/scan", json={"name": "api-base"})
    assert res.status_code == 200
    diff = res.get_json()["diff"]
    assert diff["summary"]["changed"] == 1

    res = client.post("/api/fim/scan", json={"name": "not-exists"})
    assert res.status_code == 404


def test_report_endpoints(client):
    res = client.get("/api/report.json")
    assert res.status_code == 200
    assert res.get_json()["tool"] == "securitysecure"

    res = client.get("/api/report.html")
    assert res.status_code == 200
    assert "監査レポート" in res.get_data(as_text=True)
