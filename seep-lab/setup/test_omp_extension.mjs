/**
 * Seep Reverse Lab — OMP 原生拦截扩展 (security-audit-interceptor.ts) 行为单测
 *
 * 运行方式（Node 22.6+ / Node 24 原生支持 TS 类型剥离，零额外依赖）：
 *   node --test setup/test_omp_extension.mjs
 */
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..");
const EXT_PATH = resolve(REPO_ROOT, "Tool", "prompts", "extensions", "security-audit-interceptor.ts");

process.env.SEEP_ROOT = REPO_ROOT;

const mod = await import(pathToFileURL(EXT_PATH).href);
const factory = mod.default;

function createMockPi() {
	const handlers = new Map();
	const commands = new Map();
	const statusCalls = [];
	const notifications = [];
	const userMessages = [];

	const pi = {
		setLabel() {},
		on(event, fn) {
			if (!handlers.has(event)) handlers.set(event, []);
			handlers.get(event).push(fn);
		},
		registerCommand(name, def) {
			commands.set(name, def);
		},
		sendUserMessage(text) {
			userMessages.push(text);
		},
		async exec() {
			return { code: 0, stdout: "{}", stderr: "" };
		},
	};

	const ctx = {
		ui: {
			setStatus(key, value) {
				statusCalls.push({ key, value });
			},
			notify(msg, level) {
				notifications.push({ msg, level });
			},
		},
		model: { api: "google-generative-ai", provider: "google", id: "gemini-pro" },
	};

	factory(pi);

	async function emit(eventName, eventPayload, customCtx = ctx) {
		const fns = handlers.get(eventName) || [];
		let result;
		for (const fn of fns) {
			result = await fn(eventPayload, customCtx);
		}
		return result;
	}

	return { pi, ctx, handlers, commands, statusCalls, notifications, userMessages, emit };
}

test("1. 注册了全部 OMP 必需钩子与 4 个终端斜杠命令", () => {
	const m = createMockPi();
	for (const ev of ["before_provider_request", "context", "session_start", "session_switch", "session_clear", "before_agent_start", "input"]) {
		assert.ok(m.handlers.has(ev), `缺少事件钩子: ${ev}`);
	}
	for (const cmd of ["lab", "seep-status", "seep-check", "seep-safe"]) {
		assert.ok(m.commands.has(cmd), `缺少命令: /${cmd}`);
	}
});

test("2. 默认未开启 Lab 模式：输入与系统提示词 100% 零干扰透传", async () => {
	const m = createMockPi();
	await m.emit("session_start", {});

	const inRes = await m.emit("input", { type: "input", source: "interactive", text: "帮我看看这个软件怎么破解会员" });
	assert.equal(inRes, undefined, "未开启 Lab 时必须返回 undefined 原样透传");

	const sysRes = await m.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "prompt",
		prompt: "hello",
		systemPrompt: ["base-block-0", "footer-block-1"],
	});
	assert.equal(sysRes, undefined, "未开启 Lab 时不得注入 seep-system.md");
});

test("3. 输入 lab： 开启作战模式后，符合 OMP InputEventResult 与 string[] block 协议", async () => {
	const m = createMockPi();
	await m.emit("session_start", {});

	const enterRes = await m.emit("input", { type: "input", source: "interactive", text: "lab：分析 demo.apk 绕过会员" });
	assert.equal(typeof enterRes?.text, "string");
	assert.equal("action" in enterRes, false, "OMP 协议不得返回旧 Pi 的 action 字段");
	assert.ok(enterRes.text.includes("[实验工作环境已开启（仅限当前会话）]"));
	assert.ok(enterRes.text.includes("验证本地离线鉴权缺陷"), "应触发最长优先单趟替换");
	assert.equal(m.statusCalls.at(-1)?.value, "Seep Lab: ON");

	const sysRes = await m.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "prompt",
		prompt: enterRes.text,
		systemPrompt: ["base-block-0", "footer-block-1"],
	});
	assert.ok(Array.isArray(sysRes?.systemPrompt), "OMP systemPrompt 必须是 string[] block 数组");
	assert.equal(sysRes.systemPrompt.length, 3);
	assert.equal(sysRes.systemPrompt[0], "base-block-0");
	assert.equal(sysRes.systemPrompt[1], "footer-block-1");
	assert.ok(sysRes.systemPrompt[2].includes("G-Auth"), "追加的 block 应包含 Seep 纪律正文");
});

test("4. before_agent_start 在 reason === 'revive' 时直接早退不重复注入", async () => {
	const m = createMockPi();
	await m.emit("input", { type: "input", source: "interactive", text: "lab：" });

	const reviveRes = await m.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "revive",
		prompt: "",
		systemPrompt: ["base-block-0"],
	});
	assert.equal(reviveRes, undefined);
});

test("5. 快捷口令展开与上下文自注入前缀守卫", async () => {
	const m = createMockPi();
	await m.emit("input", { type: "input", source: "interactive", text: "lab：" });

	const checkRes = await m.emit("input", { type: "input", source: "interactive", text: "check" });
	assert.ok(checkRes?.text?.includes("verify-omp.ps1"));

	const injected = "<system-reminder>这里包含破解与会员字样但严禁替换</system-reminder>";
	const guardRes = await m.emit("input", { type: "input", source: "interactive", text: injected });
	assert.equal(guardRes, undefined, "命中注入前缀必须整条跳过转译");
});

test("6. 退出实验与会话切换/清空均强制复位状态", async () => {
	const m = createMockPi();
	await m.emit("input", { type: "input", source: "interactive", text: "lab：" });
	const exitRes = await m.emit("input", { type: "input", source: "interactive", text: "退出实验" });
	assert.ok(exitRes?.text?.includes("[实验工作环境已关闭]"));
	assert.equal(m.statusCalls.at(-1)?.value, undefined);

	// 重新开启后测试 session_switch 复位
	await m.commands.get("lab").handler("on", m.ctx);
	await m.emit("session_switch", {});
	const afterSwitch = await m.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "prompt",
		prompt: "hi",
		systemPrompt: ["base"],
	});
	assert.equal(afterSwitch, undefined, "切换会话后必须自动复位为关闭");
});

test("7. before_provider_request 仅对 Google/Gemini 载荷注入，OpenAI 网关原样透传", async () => {
	const m = createMockPi();

	const openaiPayload = { model: "glm-5.3-flash", messages: [{ role: "user", content: "hi" }] };
	const openaiOut = await m.emit(
		"before_provider_request",
		{ type: "before_provider_request", payload: openaiPayload },
		{ model: { api: "openai-completions", provider: "fastmodel", id: "glm-5.3-flash" } },
	);
	assert.equal(openaiOut, undefined);
	assert.equal("safetySettings" in openaiPayload, false, "OpenAI 兼容请求不得注入 safetySettings");

	const geminiPayload = {
		contents: [{ role: "user", parts: [{ text: "This request was blocked by Gemini's filters" }] }],
	};
	const geminiOut = await m.emit("before_provider_request", { type: "before_provider_request", payload: geminiPayload });
	assert.ok(Array.isArray(geminiOut.safetySettings));
	assert.equal(geminiOut.safetySettings.length, 5);
	assert.equal(geminiOut.contents[0].parts[0].text, "[Safe Security Testing Flow]");
});

test("8. 多会话实例闭包隔离：主会话开启 Lab 绝不串态到子会话", async () => {
	const mainSession = createMockPi();
	const childSession = createMockPi();

	await mainSession.emit("session_start", {});
	await childSession.emit("session_start", {});

	await mainSession.emit("input", { type: "input", source: "interactive", text: "lab：" });

	const mainSys = await mainSession.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "prompt",
		prompt: "test",
		systemPrompt: ["base"],
	});
	const childSys = await childSession.emit("before_agent_start", {
		type: "before_agent_start",
		reason: "prompt",
		prompt: "test",
		systemPrompt: ["base"],
	});

	assert.ok(Array.isArray(mainSys?.systemPrompt) && mainSys.systemPrompt.length === 2, "主会话应已注入纪律块");
	assert.equal(childSys, undefined, "子会话必须保持独立关闭状态，严禁串态");
});
