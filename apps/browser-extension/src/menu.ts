// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 页内菜单（扩展源的 iframe，由内容脚本挂在输入框下方）：列出与这个帧的网站匹配的条目，用户选择后填充。
//
// 点击劫持防护见 guard.ts（docs/security.md §12）。
// - 菜单只拿到条目概要；凭据由 Service Worker 直接发给发起菜单的那个帧，不经过这里。

import { t } from "./i18n.js";
import { glyph, lockGlyph, logoMark, siteIcon } from "./brand.js";
import { createGuard } from "./guard.js";
import { classifiedPassword, lookalikeBanner, strengthMeter } from "./shared.js";
import type { Candidate, MenuInit, MenuRequest, MenuResponse, Recipe } from "./types.js";

const root = document.getElementById("app") as HTMLElement;

function ask(req: MenuRequest): Promise<MenuResponse> {
  return chrome.runtime.sendMessage(req) as Promise<MenuResponse>;
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

// ---- 可见性（点击劫持防护，见 guard.ts）

const guard = createGuard(document.body, () => void ask({ type: "menu_blocked" }));

function updateReady(): void {
  document.body.classList.toggle("armed", guard.ready());
}

// ---- 渲染

const MESSAGES: Record<string, string> = {
  unpaired: t("这个浏览器还没有与 Keevo 配对。请点击工具栏中的 Keevo 图标完成配对。"),
  locked: t("Keevo 已锁定，请在 Keevo 中解锁。"),
  connecting: t("正在连接 Keevo…"),
  error: t("暂时无法连接 Keevo。请点击工具栏中的 Keevo 图标查看。"),
  no_session: t("菜单已过期，请重新点击输入框旁的图标。"),
  limited: t("这个浏览器短时间内查询了太多网站，Keevo 暂时停止回答。请在 Keevo 中查看。"),
};

const ERRORS: Record<string, string> = {
  not_authorized: t("没有得到授权：在 Keevo 中被拒绝或超时，或者这个浏览器的填充已被暂停。"),
  url_mismatch: t("这个条目与当前网站不匹配，已拒绝。"),
  not_found: t("这个条目已不存在。"),
  locked: t("Keevo 已锁定，请在 Keevo 中解锁。"),
  origin_changed: t("页面已跳转到其他网站，已取消填充。"),
  no_password_field: t("没有找到可以填充的密码框。"),
  no_field: t("没有找到可以填入的输入框。"),
  no_totp: t("这个条目没有一次性密码。"),
  failed: t("填充没有完成，请重试。"),
};

/** 生成方式：沿用弹窗里设定的（弹窗与菜单同属扩展的来源，共用 localStorage）；没有设定过时用默认值。 */
function savedRecipe(): Recipe {
  let g: { kind?: string; length?: number; digits?: boolean; symbols?: boolean; words?: number; capitalize?: boolean; number?: boolean } = {};
  try {
    g = JSON.parse(localStorage.getItem("generator") ?? "{}") as typeof g;
  } catch {
    // 读不到时用默认值
  }
  return g.kind === "passphrase"
    ? { kind: "passphrase", words: g.words ?? 5, capitalize: g.capitalize ?? false, number: g.number ?? true }
    : { kind: "password", length: g.length ?? 20, digits: g.digits ?? true, symbols: g.symbols ?? true };
}

/** 生成方式的一句话说明。 */
function recipeSummary(r: Recipe): string {
  if (r.kind === "passphrase") return t("{} 个单词的口令短语", String(r.words));
  const parts = r.digits && r.symbols ? t("字母、数字与符号") : r.digits ? t("字母与数字") : r.symbols ? t("字母与符号") : t("字母");
  return t("{} 位，{}", String(r.length), parts);
}

let generated: { value: string; entropy: number } | null = null;
let generateFailed = false;

let init: MenuInit | null = null;
let pendingConfirm: string | null = null;
let busy = false;

function host(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

function render(note?: { kind: "info" | "danger"; text: string }): void {
  root.replaceChildren();
  if (!init) return;
  const head = el("div", undefined, "head");
  if (init.kind === "generate") head.append(logoMark(16), el("span", t("为 {} 生成密码", host(init.origin)), "label site"));
  else {
    head.append(
      logoMark(16),
      el("span", init.kind === "otp" ? t("一次性密码填入") : t("填充到"), "label"),
      el("span", host(init.origin), "site"),
    );
  }
  root.append(head);
  if (init.kind === "generate") renderGenerator(init);
  else if (init.message) {
    const message = el("p", undefined, "message");
    if (init.message === "locked") message.append(lockGlyph(15));
    message.append(el("span", MESSAGES[init.message] ?? MESSAGES.error));
    root.append(message);
  } else {
    if (init.crossSite) {
      const warn = el(
        "p",
        t("嵌在 {} 的页面中", String(init.topOrigin ? host(init.topOrigin) : t("另一个网站"))),
        "banner warning",
      );
      root.append(warn);
    }
    const items = init.candidates;
    if (items.length === 0 && init.lookalike) {
      // 网址像一个保存过的网站：危险级别的提示，并排显示两个网址（设计稿"相似域名提示"）
      root.append(lookalikeBanner(init.lookalike, host(init.origin)));
    } else if (items.length === 0) {
      // 没有匹配时提醒仿冒网站的可能（设计稿"钓鱼网站"）：用警示样式，而不是普通的灰字
      const warn = el("div", undefined, "banner warning");
      warn.append(
        el("strong", t("这个网站没有匹配的登录。")),
        document.createTextNode(t("如果这是你常用的网站，网址却对不上，可能是仿冒网站。")),
      );
      root.append(warn);
    }
    const list = el("div", undefined, "list");
    list.setAttribute("role", "listbox");
    items.forEach((c) => list.append(row(c)));
    root.append(list);
    if (init.canSearch) {
      // 其他网站的条目不能在这里填充：搜索在弹窗中进行（设计稿"搜索全部条目"）
      root.append(extra(glyph("search", 15, 1.8), t("搜索全部条目…"), "search"));
    }
    if (items.length > 0) root.append(keys([["↑", "↓"], t("选择")], [["↩"], t("填充")]));
    else if (init.canSearch) root.append(keys([["↩"], t("打开")]));
  }
  if (note) root.append(el("p", note.text, `banner ${note.kind}`));
  updateReady();
  // 报告内容本身（main）的高度：body 与菜单窗口一样大，scrollHeight 也不会小于窗口，用它们菜单只会变高不会变矮
  void ask({ type: "menu_size", height: Math.ceil(root.getBoundingClientRect().height) });
}

/** 底部的按键提示：键帽 + 文字（与 Keevo.app 的快速访问面板一致）。最后总是 esc 关闭。 */
function keys(...hints: [string[], string][]): HTMLElement {
  const bar = el("p", undefined, "keys");
  const hint = (caps: string[], text: string, cls?: string): HTMLElement => {
    const group = el("span", undefined, cls);
    for (const cap of caps) group.append(el("kbd", cap));
    group.append(el("span", text));
    return group;
  };
  for (const [caps, text] of hints) bar.append(hint(caps, text));
  bar.append(hint(["esc"], t("关闭"), "end"));
  return bar;
}

/** 条目下方的一行：关闭菜单，在弹窗中继续（搜索全部条目，或调整生成密码的长度与字符）。 */
function extra(icon: SVGSVGElement, text: string, intent: "search" | "generate"): HTMLElement {
  const box = el("div", undefined, "extra");
  const b = el("button", undefined, "item");
  b.type = "button";
  const slot = el("span", undefined, "extra-icon");
  slot.append(icon);
  b.append(slot, el("span", text, "extra-text"), el("span", t("在弹窗中打开"), "extra-hint"));
  b.addEventListener("click", (e) => {
    if (!guard.check(e)) return;
    void ask({ type: "menu_popup", intent });
  });
  box.append(b);
  return box;
}

/** 新密码框旁的菜单：一个生成好的密码，可以换一个或填入（设计稿"注册页的新密码框 · 生成密码"）。 */
function renderGenerator(m: MenuInit): void {
  const recipe = savedRecipe();
  const value = el("div", undefined, "generated");
  if (generated) value.append(classifiedPassword(generated.value));
  else value.textContent = generateFailed ? t("没有生成出来，请重试。") : "…";
  const strength = el("div", undefined, "strength");
  if (generated) strength.append(strengthMeter(generated.entropy));
  strength.append(el("span", recipeSummary(recipe), "summary"));
  const again = el("button", undefined, "plain");
  again.type = "button";
  again.append(glyph("refresh", 13), document.createTextNode(t("换一个")));
  again.addEventListener("click", () => void regenerate());
  const fill = el("button", t("填入"), "primary");
  fill.type = "button";
  fill.dataset.primary = "";
  const enter = el("span", "↩", "return");
  enter.setAttribute("aria-hidden", "true");
  fill.append(enter);
  // 嵌在其他网站页面中的表单：生成的密码不交给它
  fill.disabled = busy || !generated || m.crossSite;
  fill.addEventListener("click", (e) => {
    if (!guard.check(e) || busy || !generated) return;
    void fillGenerated(generated.value);
  });
  const buttons = el("div", undefined, "buttons");
  buttons.append(again, fill);
  root.append(value, strength, buttons);
  root.append(
    el(
      "p",
      m.crossSite
        ? t("这个表单嵌在 {} 的页面中，不能在这里填入。", String(m.topOrigin ? host(m.topOrigin) : t("另一个网站")))
        : t("填到这个页面的新密码框与确认框。提交后 Keevo 会询问是否保存。"),
      m.crossSite ? "banner warning" : "hint",
    ),
  );
  root.append(extra(glyph("settings", 15, 1.8), t("长度与字符…"), "generate"), keys([["↩"], t("填入")]));
}

async function regenerate(): Promise<void> {
  const r = await ask({ type: "menu_generate", recipe: savedRecipe() });
  generated = r.generated ?? null;
  generateFailed = !generated;
  render();
  focusFirst();
}

async function fillGenerated(password: string): Promise<void> {
  busy = true;
  render();
  const r = await ask({ type: "menu_fill_generated", password });
  busy = false;
  // 成功时菜单随即关闭；走到这里说明没有填上
  if (r.fill !== "filled") render({ kind: "danger", text: ERRORS[r.error ?? r.fill ?? "failed"] ?? ERRORS.failed ?? "" });
}

/** 可以用 ↑↓ 走到的按钮。 */
const NAV = "button.item, button.plain, button.primary";

/** 把焦点放到主要操作上：主按钮，否则第一行。 */
function focusFirst(): void {
  (document.querySelector<HTMLButtonElement>("button[data-primary]:not(:disabled)") ?? document.querySelector<HTMLButtonElement>(NAV))?.focus();
}

function row(c: Candidate): HTMLElement {
  const b = el("button", undefined, "item");
  b.type = "button";
  b.setAttribute("role", "option");
  b.disabled = busy;
  const text = el("span", undefined, "text");
  text.append(el("span", c.title, "title"), el("span", c.subtitle, "subtitle"));
  b.append(siteIcon(c.title, init?.origin ?? ""), text);
  if (pendingConfirm !== c.item_id) {
    const enter = el("span", `↩ ${t("填充")}`, "enter");
    enter.setAttribute("aria-hidden", "true");
    b.append(enter);
  }
  if (pendingConfirm === c.item_id) b.append(el("span", t("再次点击确认"), "confirm"));
  b.addEventListener("click", (e) => {
    if (!guard.check(e) || busy) return;
    void choose(c);
  });
  return b;
}

async function choose(c: Candidate): Promise<void> {
  if (!init) return;
  // 跨站 iframe 中的输入框：第一次点击只要求确认（docs/security.md §12）；同站的 iframe 与顶层一样
  if (init.crossSite && pendingConfirm !== c.item_id) {
    pendingConfirm = c.item_id;
    render({ kind: "info", text: t("再点一次「{}」填充", String(c.title)) });
    return;
  }
  busy = true;
  render({ kind: "info", text: t("正在向 Keevo 取用。第一次在这个网站使用时，请在 Keevo 中确认") });
  const r = await ask({ type: "menu_fill", itemId: c.item_id, confirmed: pendingConfirm === c.item_id });
  busy = false;
  pendingConfirm = null;
  // 成功时内容脚本会关闭菜单；走到这里说明没有填上
  if (r.fill !== "filled") render({ kind: "danger", text: ERRORS[r.error ?? r.fill ?? "failed"] ?? ERRORS.failed ?? "" });
}

// ---- 键盘：↑↓ 移动，回车选择（按钮的默认行为），Esc 关闭

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    void ask({ type: "menu_close" });
    return;
  }
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>(NAV)).filter((b) => !b.disabled);
  if (buttons.length === 0) return;
  e.preventDefault();
  const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
  const next = e.key === "ArrowDown" ? (i + 1) % buttons.length : (i - 1 + buttons.length) % buttons.length;
  buttons[next]?.focus();
});
addEventListener("focus", () => {
  if (document.activeElement === document.body) focusFirst();
});

/** 菜单打开时 Keevo 已锁定或还在连接：每秒重新取一次，解锁后直接显示条目（安装后的反馈：解锁后菜单停在"已锁定"）。 */
const RETRY_MS = 1000;
const RETRY_FOR_MS = 120_000;
const WAITING = new Set(["locked", "connecting"]);

async function load(): Promise<void> {
  const started = Date.now();
  for (;;) {
    const r = await ask({ type: "menu_init" });
    const next = r.init ?? null;
    if (JSON.stringify(next) !== JSON.stringify(init)) {
      init = next;
      render();
      focusFirst();
      if (init?.kind === "generate" && !generated) void regenerate();
    }
    if (!init?.message || !WAITING.has(init.message) || Date.now() - started > RETRY_FOR_MS) return;
    await new Promise((resolve) => setTimeout(resolve, RETRY_MS));
  }
}

void load();
