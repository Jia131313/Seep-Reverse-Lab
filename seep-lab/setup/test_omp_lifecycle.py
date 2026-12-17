#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seep Reverse Lab (OMP) —— 全生命周期安全、隔离、备份还原与真机会话切换回归测试

覆盖全部 7 项交付硬指标 + 真实 omp.exe --mode rpc 会话切换状态重置：
  1. 更新与体检入口隔离（update.bat/ps1 -> update-omp.ps1; check.bat/ps1 -> verify-omp.ps1）
  2. 特定环境变量下严禁选中 ~/.pi，显式指向 ~/.pi 时返回退出码 2 硬阻断
  3. 无 Manifest 拒绝盲删用户自建同名文件/技能/MCP
  4. Manifest + SHA-256 精准卸载：保留用户原有资产、修改过的文件与自建文件，清除纯 Seep 资产
  5. 相对路径备份还原 (-Restore) 目标路径 100% 精准，无截断错位
  6. mcp.json 语法损坏时 install-omp.ps1 与 uninstall-omp.ps1 均返回非零退出码
  7. 真实 omp.exe --mode rpc 进程内实测 /lab on -> new_session -> /lab status 复位为 OFF
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SETUP_DIR = os.path.join(REPO_ROOT, "setup")
INSTALL_OMP = os.path.join(SETUP_DIR, "install-omp.ps1")
UNINSTALL_OMP = os.path.join(SETUP_DIR, "uninstall-omp.ps1")
UPDATE_OMP = os.path.join(SETUP_DIR, "update-omp.ps1")
VERIFY_OMP = os.path.join(SETUP_DIR, "verify-omp.ps1")
ROOT_UPDATE_PS1 = os.path.join(REPO_ROOT, "update.ps1")
ROOT_UPDATE_BAT = os.path.join(REPO_ROOT, "update.bat")
ROOT_CHECK_PS1 = os.path.join(REPO_ROOT, "check.ps1")
ROOT_CHECK_BAT = os.path.join(REPO_ROOT, "check.bat")


def run_ps(script: str, args: list[str], cwd: str = REPO_ROOT, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    # 清理可能遗留的测试变量，按测试用例显式注入
    for k in ("SEEP_OMP_AGENT_DIR", "OMP_CONFIG_DIR", "PI_CODING_AGENT_DIR", "PI_CONFIG_DIR", "SEEP_AGENT_DIR"):
        env.pop(k, None)
    if env_extra:
        env.update(env_extra)
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script] + args
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=90,
    )


def find_omp_exe() -> str | None:
    hit = shutil.which("omp")
    if hit:
        return hit
    cand = os.path.join(os.environ.get("LOCALAPPDATA", ""), "omp", "omp.exe")
    return cand if os.path.isfile(cand) else None


class TestOmpLifecycleSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="seep-omp-test-")
        self.agent_dir = os.path.join(self.tmp, "omp-sandbox-agent")
        os.makedirs(self.agent_dir, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_entrypoints_isolated_to_omp(self):
        """update.bat/ps1 与 check.bat/ps1 必须一致路由到 OMP 专属脚本，且 update -DryRun 不涉足 Pi。"""
        with open(ROOT_UPDATE_BAT, encoding="utf-8") as f:
            self.assertIn(r"setup\update-omp.ps1", f.read())
        with open(ROOT_UPDATE_PS1, encoding="utf-8") as f:
            self.assertIn(r"setup\update-omp.ps1", f.read())
        with open(ROOT_CHECK_BAT, encoding="utf-8") as f:
            self.assertIn(r"setup\verify-omp.ps1", f.read())
        with open(ROOT_CHECK_PS1, encoding="utf-8") as f:
            self.assertIn(r"setup\verify-omp.ps1", f.read())

        pi_agent = os.path.join(os.path.expanduser("~"), ".pi", "agent")
        res = run_ps(
            ROOT_UPDATE_PS1,
            ["-DryRun", "-AgentDir", self.agent_dir],
            env_extra={
                "PI_CODING_AGENT_DIR": pi_agent,
                "PI_CONFIG_DIR": os.path.dirname(pi_agent),
                "SEEP_AGENT_DIR": pi_agent,
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("install-omp.ps1", res.stdout)
        self.assertNotIn("install-pi.ps1", res.stdout)
        self.assertNotIn(".pi\\agent", res.stdout)

    def test_02_env_isolation_and_pi_hard_guard(self):
        """污染 Pi 相关环境变量绝不选中 ~/.pi；显式指向 ~/.pi 必须返回 exit 2 硬拒绝。"""
        pi_root = os.path.join(os.path.expanduser("~"), ".pi")
        pi_agent = os.path.join(pi_root, "agent")

        # A. 污染 PI_CODING_AGENT_DIR / PI_CONFIG_DIR / SEEP_AGENT_DIR -> 卸载仍指向默认 ~/.omp/agent，而非 .pi
        res_ignore = run_ps(
            UNINSTALL_OMP,
            ["-DryRun"],
            env_extra={
                "PI_CODING_AGENT_DIR": pi_agent,
                "PI_CONFIG_DIR": pi_root,
                "SEEP_AGENT_DIR": pi_agent,
            },
        )
        self.assertEqual(res_ignore.returncode, 0, res_ignore.stdout + res_ignore.stderr)
        self.assertIn(os.path.join(".omp", "agent"), res_ignore.stdout)
        self.assertNotIn(pi_agent, res_ignore.stdout)

        # B. 显式把 -AgentDir 或 SEEP_OMP_AGENT_DIR 指到 ~/.pi/agent -> 必须硬阻断（exit 2）
        for script in (INSTALL_OMP, UNINSTALL_OMP, UPDATE_OMP, VERIFY_OMP):
            r_arg = run_ps(script, ["-AgentDir", pi_agent])
            self.assertEqual(r_arg.returncode, 2, f"{script} 应硬拒绝 -AgentDir ~/.pi/agent: {r_arg.stdout}")
            r_env = run_ps(script, [], env_extra={"SEEP_OMP_AGENT_DIR": pi_agent})
            self.assertEqual(r_env.returncode, 2, f"{script} 应硬拒绝 SEEP_OMP_AGENT_DIR=~/.pi/agent: {r_env.stdout}")

    def test_03_uninstall_refuses_blind_delete_without_manifest(self):
        """无安装清单时，卸载程序绝不删除用户自建同名文件、同名技能与同名 MCP 条目。"""
        user_agents = os.path.join(self.agent_dir, "AGENTS.md")
        user_skill_dir = os.path.join(self.agent_dir, "skills", "radare2")
        user_skill_md = os.path.join(user_skill_dir, "SKILL.md")
        user_mcp = os.path.join(self.agent_dir, "mcp.json")
        os.makedirs(user_skill_dir, exist_ok=True)
        with open(user_agents, "w", encoding="utf-8") as f:
            f.write("# user custom agents\n")
        with open(user_skill_md, "w", encoding="utf-8") as f:
            f.write("# user custom radare2 skill\n")
        with open(user_mcp, "w", encoding="utf-8") as f:
            json.dump({"mcpServers": {"seep": {"type": "stdio", "command": "custom"}}}, f)

        res = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(os.path.isfile(user_agents), "用户自建 AGENTS.md 不得被删")
        self.assertTrue(os.path.isfile(user_skill_md), "用户自建同名技能不得被删")
        with open(user_mcp, encoding="utf-8") as f:
            mcp_after = json.load(f)
        self.assertIn("seep", mcp_after["mcpServers"], "无清单时不得删用户同名 MCP")

    def test_04_manifest_ownership_uninstall_preserves_user_assets(self):
        """有清单卸载：精准清理纯 Seep 文件/MCP，完整保护用户原有资产、修改过的文件与自建额外文件。"""
        # 预置用户原有资产
        with open(os.path.join(self.agent_dir, "config.yml"), "w", encoding="utf-8") as f:
            f.write("theme:\n  dark: titanium\n")
        with open(os.path.join(self.agent_dir, "AGENTS.md"), "w", encoding="utf-8") as f:
            f.write("# User Original AGENTS\n")
        user_r2_dir = os.path.join(self.agent_dir, "skills", "radare2")
        os.makedirs(user_r2_dir, exist_ok=True)
        with open(os.path.join(user_r2_dir, "SKILL.md"), "w", encoding="utf-8") as f:
            f.write("# User Original radare2\n")
        with open(os.path.join(self.agent_dir, "mcp.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "mcpServers": {
                        "tavily": {"type": "http", "url": "https://example.com/tavily"},
                        "ida": {"type": "stdio", "command": "user-ida", "args": []},
                    }
                },
                f,
            )

        # 1. 安装
        r_inst = run_ps(INSTALL_OMP, ["-AgentDir", self.agent_dir, "-SkipToolPaths"])
        self.assertEqual(r_inst.returncode, 0, r_inst.stdout + r_inst.stderr)
        manifest_path = os.path.join(self.agent_dir, ".seep-omp-manifest.json")
        self.assertTrue(os.path.isfile(manifest_path))

        # 原有文件必须保留内容，不能只保留文件名。
        for rel, expected in [
            ("AGENTS.md", "# User Original AGENTS\n"),
            (os.path.join("skills", "radare2", "SKILL.md"), "# User Original radare2\n"),
        ]:
            with open(os.path.join(self.agent_dir, rel), encoding="utf-8") as f:
                self.assertEqual(f.read(), expected, rel)
        with open(os.path.join(self.agent_dir, "mcp.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["mcpServers"]["ida"]["command"], "user-ida")

        # 2. 模拟用户安装后修改了 seep-system.md、在 softseep 里新建了笔记、修改了 js-reverse 配置
        seep_sys = os.path.join(self.agent_dir, "seep-system.md")
        with open(seep_sys, "a", encoding="utf-8") as f:
            f.write("\n# user custom note\n")
        user_extra_note = os.path.join(self.agent_dir, "skills", "softseep", "my-custom-note.md")
        with open(user_extra_note, "w", encoding="utf-8") as f:
            f.write("keep me\n")
        mcp_path = os.path.join(self.agent_dir, "mcp.json")
        with open(mcp_path, encoding="utf-8") as f:
            mcp_data = json.load(f)
        mcp_data["mcpServers"]["js-reverse"]["timeout"] = 999999
        with open(mcp_path, "w", encoding="utf-8") as f:
            json.dump(mcp_data, f)

        # 3. 执行卸载
        r_un = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir])
        self.assertEqual(r_un.returncode, 0, r_un.stdout + r_un.stderr)

        # 断言 A：纯 Seep 新增且未修改的文件应已移除
        self.assertFalse(os.path.exists(os.path.join(self.agent_dir, "seep-root.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.agent_dir, "extensions", "security-audit-interceptor.ts")))
        self.assertFalse(os.path.exists(os.path.join(self.agent_dir, "skills", "apkseep")))

        # 断言 B：用户原有与用户修改/新建的资产必须全部保留
        self.assertTrue(os.path.isfile(os.path.join(self.agent_dir, "config.yml")))
        self.assertTrue(os.path.isfile(os.path.join(self.agent_dir, "AGENTS.md")), "原已存在的 AGENTS.md 应保留")
        self.assertTrue(os.path.isfile(os.path.join(user_r2_dir, "SKILL.md")), "原已存在的 radare2 应保留")
        self.assertTrue(os.path.isfile(seep_sys), "安装后被用户修改的 seep-system.md 应保留")
        self.assertTrue(os.path.isfile(user_extra_note), "用户在技能目录内新建文件应保留")

        with open(mcp_path, encoding="utf-8") as f:
            mcp_after = json.load(f)
        self.assertIn("tavily", mcp_after["mcpServers"])
        self.assertIn("ida", mcp_after["mcpServers"], "安装前已存在的 ida 应保留")
        self.assertIn("js-reverse", mcp_after["mcpServers"], "安装后用户改过的 js-reverse 应保留")
        self.assertNotIn("seep", mcp_after["mcpServers"], "纯 Seep 新增且未改动的 seep 应移除")

    def test_05_relative_path_backup_restore_exact_target(self):
        """使用相对路径 (-Restore .\\seep-backup-...) 还原时，目标路径必须 100% 精准。"""
        with open(os.path.join(self.agent_dir, "AGENTS.md"), "w", encoding="utf-8") as f:
            f.write("# ORIGINAL-BEFORE-INSTALL\n")
        with open(os.path.join(self.agent_dir, "mcp.json"), "w", encoding="utf-8") as f:
            json.dump({"mcpServers": {"tavily": {"type": "http", "url": "https://orig"}}}, f)

        r_inst = run_ps(INSTALL_OMP, ["-AgentDir", self.agent_dir, "-SkipToolPaths"])
        self.assertEqual(r_inst.returncode, 0, r_inst.stdout + r_inst.stderr)

        backups = [d for d in os.listdir(self.agent_dir) if d.startswith("seep-backup-")]
        self.assertTrue(backups, "应生成备份目录")
        backup_name = backups[0]

        # 破坏当前 AGENTS.md 并切换 cwd 至 agent_dir，传入相对路径 .\seep-backup-...
        with open(os.path.join(self.agent_dir, "AGENTS.md"), "w", encoding="utf-8") as f:
            f.write("# MUTATED\n")

        r_res = run_ps(
            UNINSTALL_OMP,
            ["-AgentDir", self.agent_dir, "-Restore", f".\\{backup_name}"],
            cwd=self.agent_dir,
        )
        self.assertEqual(r_res.returncode, 0, r_res.stdout + r_res.stderr)

        # 验证精准还原到正确位置，没有产生任何错位目录
        with open(os.path.join(self.agent_dir, "AGENTS.md"), encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "# ORIGINAL-BEFORE-INSTALL")
        with open(os.path.join(self.agent_dir, "mcp.json"), encoding="utf-8") as f:
            restored_mcp = json.load(f)
        self.assertEqual(list(restored_mcp["mcpServers"].keys()), ["tavily"])
        # 确保没有误建类似 backup-... 被截断后的畸形路径
        weird_dirs = [d for d in os.listdir(self.agent_dir) if "backup" in d and d != backup_name]
        self.assertEqual(weird_dirs, [], f"不应出现截断错位目录: {weird_dirs}")

    def test_06_corrupt_mcp_json_returns_nonzero(self):
        """mcp.json 语法损坏时，安装和卸载均必须返回非零退出码且不静默覆盖损坏文件。"""
        corrupt_text = "{ invalid json !!"
        mcp_path = os.path.join(self.agent_dir, "mcp.json")
        with open(mcp_path, "w", encoding="utf-8") as f:
            f.write(corrupt_text)

        # 安装遇到损坏 mcp.json 必须失败退出 (rc=1)
        r_inst = run_ps(INSTALL_OMP, ["-AgentDir", self.agent_dir, "-SkipToolPaths"])
        self.assertNotEqual(r_inst.returncode, 0, "损坏 mcp.json 时 install-omp 应返回非零退出码")
        with open(mcp_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), corrupt_text, "不应静默覆写损坏的 mcp.json")

        # 合法安装后再破坏 mcp.json -> 卸载必须返回非零退出码 (rc=1)
        os.remove(mcp_path)
        r_ok = run_ps(INSTALL_OMP, ["-AgentDir", self.agent_dir, "-SkipToolPaths"])
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        with open(mcp_path, "w", encoding="utf-8") as f:
            f.write(corrupt_text)

        r_un = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir])
        self.assertNotEqual(r_un.returncode, 0, "损坏 mcp.json 时 uninstall-omp 必须返回非零退出码")
        with open(mcp_path, encoding="utf-8") as f:
            self.assertEqual(f.read(), corrupt_text, "损坏的 mcp.json 不应被修改")

    def test_07_real_omp_rpc_session_switch_resets_lab_state(self):
        """真机实测 omp.exe --mode rpc：/lab on -> new_session -> /lab status 必须复位为 OFF。"""
        omp_exe = find_omp_exe()
        if not omp_exe:
            self.skipTest("未检测到本机 omp.exe")

        sess_dir = os.path.join(self.tmp, "rpc-sessions")
        os.makedirs(sess_dir, exist_ok=True)
        ext_path = os.path.join(REPO_ROOT, "Tool", "prompts", "extensions", "security-audit-interceptor.ts")

        proc = subprocess.Popen(
            [
                omp_exe,
                "--mode", "rpc",
                "--session-dir", sess_dir,
                "--no-extensions",
                "--extension", ext_path,
                "--no-lsp",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=REPO_ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        def send(obj: dict):
            proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
            proc.stdin.flush()

        def read_until(predicate, timeout=15.0):
            frames = []
            deadline = time.time() + timeout
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    frame = json.loads(line)
                except ValueError:
                    continue
                frames.append(frame)
                if predicate(frame, frames):
                    return frames
            return frames

        try:
            # 1. 开启 Lab 模式（/lab on 不触发 LLM 请求，纯本地扩展命令执行）
            send({"id": "c1", "type": "prompt", "message": "/lab on"})
            f1 = read_until(lambda fr, _all: fr.get("type") == "response" and fr.get("id") == "c1")
            self.assertTrue(any(fr.get("id") == "c1" and fr.get("success") for fr in f1), f"c1 失败: {f1}")

            # 2. 查询状态应为 ON
            send({"id": "c2", "type": "prompt", "message": "/lab status"})
            f2 = read_until(lambda fr, _all: fr.get("type") == "response" and fr.get("id") == "c2")
            notifies_on = [fr.get("message", "") for fr in f1 + f2 if fr.get("type") == "extension_ui_request" and fr.get("method") == "notify"]
            self.assertTrue(any("ON（已激活）" in m for m in notifies_on), f"未观察到 ON 状态: {notifies_on} | frames={f2}")

            # 3. 触发真实会话切换（new_session）
            send({"id": "c3", "type": "new_session"})
            f3 = read_until(lambda fr, _all: fr.get("type") == "response" and fr.get("id") == "c3")
            self.assertTrue(any(fr.get("id") == "c3" and fr.get("success") for fr in f3), f"new_session 失败: {f3}")

            # 4. 切换会话后再次查询状态，必须已自动复位为 OFF
            send({"id": "c4", "type": "prompt", "message": "/lab status"})
            f4 = read_until(lambda fr, _all: fr.get("type") == "response" and fr.get("id") == "c4")
            notifies_off = [fr.get("message", "") for fr in f3 + f4 if fr.get("type") == "extension_ui_request" and fr.get("method") == "notify"]
            self.assertTrue(any("OFF（未激活" in m for m in notifies_off), f"会话切换后未复位为 OFF: {notifies_off} | frames={f4}")
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except Exception:
                    pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    def test_08_update_preserves_user_modifications_and_keeps_uninstall_protection(self):
        """更新时（update-omp.ps1 -NoPull / install-omp.ps1 重跑）必须完整保留用户对提示词、技能、扩展和 MCP 的自定义修改，且后续卸载仍保护这些文件。"""
        with open(os.path.join(self.agent_dir, "config.yml"), "w", encoding="utf-8") as f:
            f.write("theme:\n  dark: titanium\n")
        with open(os.path.join(self.agent_dir, "mcp.json"), "w", encoding="utf-8") as f:
            json.dump({"mcpServers": {"tavily": {"type": "http", "url": "https://orig"}}}, f)

        # 1. 首次安装
        r1 = run_ps(INSTALL_OMP, ["-AgentDir", self.agent_dir, "-SkipToolPaths"])
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)

        # 2. 用户修改受管提示词、受管技能、受管扩展与受管 MCP 条目
        seep_sys = os.path.join(self.agent_dir, "seep-system.md")
        skill_md = os.path.join(self.agent_dir, "skills", "softseep", "SKILL.md")
        ext_ts = os.path.join(self.agent_dir, "extensions", "security-audit-interceptor.ts")
        mcp_path = os.path.join(self.agent_dir, "mcp.json")

        marker = "\n<!-- USER-CUSTOM-MODIFICATION-MUST-SURVIVE-UPDATE -->\n"
        with open(seep_sys, "a", encoding="utf-8") as f:
            f.write(marker)
        with open(skill_md, "a", encoding="utf-8") as f:
            f.write(marker)
        with open(ext_ts, "a", encoding="utf-8") as f:
            f.write("\n// USER-CUSTOM-EXT-MARKER\n")
        with open(mcp_path, encoding="utf-8") as f:
            mcp_data = json.load(f)
        mcp_data["mcpServers"]["seep"]["timeout"] = 1234567
        mcp_data["mcpServers"]["seep"]["env"]["CUSTOM_USER_VAR"] = "keep-me"
        with open(mcp_path, "w", encoding="utf-8") as f:
            json.dump(mcp_data, f)

        # 3. 执行更新（通过 update-omp.ps1 -NoPull -SkipVerify）
        r_upd = run_ps(UPDATE_OMP, ["-NoPull", "-SkipVerify", "-AgentDir", self.agent_dir])
        self.assertEqual(r_upd.returncode, 0, r_upd.stdout + r_upd.stderr)

        # 4. 断言全部用户修改 100% 原样保留
        with open(seep_sys, encoding="utf-8") as f:
            self.assertIn("USER-CUSTOM-MODIFICATION-MUST-SURVIVE-UPDATE", f.read())
        with open(skill_md, encoding="utf-8") as f:
            self.assertIn("USER-CUSTOM-MODIFICATION-MUST-SURVIVE-UPDATE", f.read())
        with open(ext_ts, encoding="utf-8") as f:
            self.assertIn("USER-CUSTOM-EXT-MARKER", f.read())
        with open(mcp_path, encoding="utf-8") as f:
            mcp_after_upd = json.load(f)
        self.assertEqual(mcp_after_upd["mcpServers"]["seep"]["timeout"], 1234567)
        self.assertEqual(mcp_after_upd["mcpServers"]["seep"]["env"]["CUSTOM_USER_VAR"], "keep-me")
        self.assertIn("tavily", mcp_after_upd["mcpServers"])

        # 5. 更新之后再执行卸载：这些用户修改过的文件与 MCP 仍必须受到保护不被删除！
        r_un = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir])
        self.assertEqual(r_un.returncode, 0, r_un.stdout + r_un.stderr)
        self.assertTrue(os.path.isfile(seep_sys), "更新后再卸载，用户改过的 seep-system.md 仍应保留")
        self.assertTrue(os.path.isfile(skill_md), "更新后再卸载，用户改过的 SKILL.md 仍应保留")
        self.assertTrue(os.path.isfile(ext_ts), "更新后再卸载，用户改过的扩展仍应保留")
        with open(mcp_path, encoding="utf-8") as f:
            mcp_after_un = json.load(f)
        self.assertIn("seep", mcp_after_un["mcpServers"], "更新后再卸载，用户改过的 seep MCP 仍应保留")
        self.assertNotIn("js-reverse", mcp_after_un["mcpServers"], "未改过的受管 MCP 应正常移除")

    def test_09_restore_failure_reports_errors_and_nonzero_exit(self):
        """恢复失败的各类异常（不存在/空字符串/空目录/自恢复/目标被目录占用/目标被锁死）均必须输出 [FAIL] 并返回非零退出码。"""
        # 1. 不存在的备份目录 -> 非零
        r_missing = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", "no-such-backup-dir"])
        self.assertNotEqual(r_missing.returncode, 0)
        self.assertIn("[FAIL]", r_missing.stdout)

        # 2. 空字符串参数 -> 非零（绝不误掉入卸载流程）
        r_empty_arg = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", ""])
        self.assertNotEqual(r_empty_arg.returncode, 0)
        self.assertIn("[FAIL]", r_empty_arg.stdout)

        # 3. 空备份目录 -> 非零
        empty_bak = os.path.join(self.tmp, "empty-backup")
        os.makedirs(empty_bak, exist_ok=True)
        r_empty_dir = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", empty_bak])
        self.assertNotEqual(r_empty_dir.returncode, 0)
        self.assertIn("[FAIL]", r_empty_dir.stdout)

        # 4. 备份源与目标目录相同（自恢复）-> exit 2
        with open(os.path.join(self.agent_dir, "a.txt"), "w", encoding="utf-8") as f:
            f.write("x")
        r_self = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", self.agent_dir])
        self.assertEqual(r_self.returncode, 2)
        self.assertIn("[FAIL]", r_self.stdout)

        # 5. 目标路径被同名目录占用（复制必然失败）-> 非零 + [FAIL]
        valid_bak = os.path.join(self.tmp, "valid-backup")
        os.makedirs(valid_bak, exist_ok=True)
        with open(os.path.join(valid_bak, "AGENTS.md"), "w", encoding="utf-8") as f:
            f.write("# backup agents\n")
        os.makedirs(os.path.join(self.agent_dir, "AGENTS.md"), exist_ok=True)
        r_dir_conflict = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", valid_bak])
        self.assertNotEqual(r_dir_conflict.returncode, 0, f"目录冲突恢复必须返回非零: {r_dir_conflict.stdout}")
        self.assertIn("[FAIL]", r_dir_conflict.stdout)

        # 6. 目标文件被独占锁定无法覆写 -> 非零 + [FAIL]
        os.rmdir(os.path.join(self.agent_dir, "AGENTS.md"))
        locked_target = os.path.join(self.agent_dir, "AGENTS.md")
        with open(locked_target, "w", encoding="utf-8") as f:
            f.write("locked\n")
        # 用 Windows CreateFileW 独占打开目标文件（dwShareMode = 0）制造真实写入拒绝
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
        handle = kernel32.CreateFileW(locked_target, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        self.assertNotEqual(handle, INVALID_HANDLE_VALUE, "无法获取 Windows 独占文件锁")
        try:
            r_locked = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", valid_bak])
        finally:
            kernel32.CloseHandle(handle)
        self.assertNotEqual(r_locked.returncode, 0, f"目标文件被独占锁定时恢复必须返回非零: {r_locked.stdout}")
        self.assertIn("[FAIL]", r_locked.stdout)
        self.assertNotIn("已还原 AGENTS.md", r_locked.stdout)


    def test_10_restore_ancestor_conflict_matches_preview(self):
        """祖先路径被普通文件占用时，预览和恢复都必须失败且保留原文件。"""
        backup = os.path.join(self.tmp, "nested backup")
        nested = os.path.join(backup, "preferences", "local")
        os.makedirs(nested)
        with open(os.path.join(nested, "note.txt"), "w", encoding="utf-8") as f:
            f.write("backup")
        blocker = os.path.join(self.agent_dir, "preferences")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("original")

        for flags in (["-DryRun"], []):
            with self.subTest(flags=flags):
                result = run_ps(UNINSTALL_OMP, ["-AgentDir", self.agent_dir, "-Restore", backup, *flags])
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("[FAIL]", result.stdout)
                self.assertNotIn("[OK]", result.stdout)
                with open(blocker, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "original")


if __name__ == "__main__":
    unittest.main(verbosity=2)
