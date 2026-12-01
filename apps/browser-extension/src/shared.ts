// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 弹窗与页内菜单共用的界面片段：相似域名提示、生成的密码的分色显示与强度条。样式在 base.css。

import { t } from "./i18n.js";
import type { Lookalike } from "./types.js";

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

/** 把 `text` 中 [from, to) 的一段标出来（加粗并加下划线，不只靠颜色）。 */
function marked(text: string, from: number, to: number): HTMLElement {
  const box = el("span", undefined, "domain");
  if (from >= to) {
    box.textContent = text;
    return box;
  }
  box.append(text.slice(0, from), el("b", text.slice(from, to), "diff"), text.slice(to));
  return box;
}

/** 两个字符串去掉相同的开头与结尾后，各自不同的那一段。 */
function difference(a: string, b: string): { a: [number, number]; b: [number, number] } {
  const [ca, cb] = [Array.from(a), Array.from(b)];
  let prefix = 0;
  while (prefix < ca.length && prefix < cb.length && ca[prefix] === cb[prefix]) prefix++;
  let suffix = 0;
  while (
    suffix < ca.length - prefix &&
    suffix < cb.length - prefix &&
    ca[ca.length - 1 - suffix] === cb[cb.length - 1 - suffix]
  ) {
    suffix++;
  }
  const units = (chars: string[], n: number): number => chars.slice(0, n).join("").length;
  return {
    a: [units(ca, prefix), units(ca, ca.length - suffix)],
    b: [units(cb, prefix), units(cb, cb.length - suffix)],
  };
}

/**
 * 相似域名提示（设计稿"相似域名提示"，docs/security.md §12）：当前网站没有匹配的登录，但网址像一个保存过的网站。
 * `host`：当前网站的主机。并排显示两个网址，标出不同的地方。
 */
export function lookalikeBanner(l: Lookalike, host: string): HTMLElement {
  const banner = el("div", undefined, "banner danger lookalike");
  banner.setAttribute("role", "alert");
  banner.append(el("strong", t("看起来像 {}，但不是同一个网站", String(l.saved))));
  const compare = el("div", undefined, "compare");
  let here: HTMLElement;
  let saved: HTMLElement;
  if (l.kind === "embedded") {
    // 保存的网址被放在前面当子域名：标出真正决定归属的那一段
    const shown = host.toLowerCase().endsWith(l.site) ? host.toLowerCase() : l.site;
    here = marked(shown, shown.length - l.site.length, shown.length);
    saved = marked(l.saved, 0, 0);
  } else {
    const d = difference(l.site, l.saved);
    here = marked(l.site, d.a[0], d.a[1]);
    saved = marked(l.saved, d.b[0], d.b[1]);
  }
  here.classList.add("here");
  compare.append(el("span", t("这个网站"), "which"), here, el("span", t("你保存的"), "which"), saved);
  banner.append(compare);
  banner.append(
    el(
      "span",
      l.kind === "embedded"
        ? t("真正的网站是 {}。请核对地址栏，不要在这里输入密码。", String(l.site))
        : t("请核对地址栏。Keevo 不会在这里填充，也请不要手动输入密码。"),
    ),
  );
  return banner;
}

/** 生成的密码：数字与符号分色，便于手动输入时分辨（与 Keevo.app 一致）。 */
export function classifiedPassword(value: string): HTMLElement {
  const out = el("span", undefined, "classified");
  for (const ch of value) {
    const span = el("span", ch);
    if (/[0-9]/.test(ch)) span.className = "digit";
    else if (!/[\p{L}]/u.test(ch)) span.className = "symbol";
    out.append(span);
  }
  return out;
}

/** 强度：文字、四段条与颜色一起表示（与 Keevo.app 的划分一致）。 */
export function strengthMeter(bits: number): HTMLElement {
  const [level, label, cls]: [number, string, string] =
    bits < 40 ? [1, t("弱"), "danger"] : bits < 60 ? [2, t("一般"), "warning"] : bits < 80 ? [3, t("强"), "success"] : [4, t("很强"), "success"];
  const box = el("div", undefined, `meter ${cls}`);
  box.setAttribute("role", "img");
  box.setAttribute("aria-label", t("强度：{}", String(label)));
  for (let i = 1; i <= 4; i++) box.append(el("span", undefined, i <= level ? "bar on" : "bar"));
  box.append(el("span", label, "level"));
  return box;
}
