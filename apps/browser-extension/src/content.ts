// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 内容脚本（隔离环境，所有帧）：识别登录字段、在输入框旁显示 Keevo 图标、打开页内菜单、执行填充；
// 检测登录表单的提交，在顶层帧显示保存栏（协议 v2，spec/ipc.md §5.5）。
//
// - 只在可信的用户手势后打开菜单（event.isTrusted），从不在页面加载时自动填充（docs/security.md §12）；
// - 图标与菜单挂在封闭的 shadow root 中，并用 popover 置于顶层；菜单本身是扩展源的 iframe（menu.html），
//   页面读不到其中的内容；样式全部用 CSSOM 设置，不受页面 CSP 的 style-src 限制；
// - 这里不持有任何密钥：凭据只在填充的瞬间经过，填完即丢弃；
// - 由 manifest 动态注册（标准模式），或在弹窗与快捷键时由 Service Worker 注入（最小权限模式），
//   因此必须是普通脚本、不能 import，并且重复注入时只初始化一次。

(() => {
  const FLAG = "__keevoContent";
  const scope = globalThis as unknown as Record<string, unknown>;
  if (scope[FLAG]) return;
  scope[FLAG] = true;

  /** generate：注册或修改密码表单中的新密码框，菜单给出一个生成好的密码。 */
  type Kind = "login" | "otp" | "generate";
  type FillOutcome = "filled" | "origin_changed" | "no_password_field" | "no_field";

  interface FillMessage {
    type: "fill";
    origin: string;
    username: string;
    password: string;
    totp?: string;
    /** 填入页内菜单的锚点字段（菜单发起时），否则自动寻找页面中的登录表单（弹窗发起时）。 */
    anchored: boolean;
    kind: Kind;
  }
  /** 弹窗"生成密码 → 填入网页"：只填密码框，不填用户名。 */
  interface FillNewPasswordMessage {
    type: "fill_new_password";
    origin: string;
    password: string;
    /** 页内菜单发起：只填菜单锚点所在的表单。 */
    anchored?: boolean;
  }
  type Incoming =
    | FillMessage
    | FillNewPasswordMessage
    /** 关闭菜单（Service Worker 发起，已删除会话，不必回告）。`refocus`：把焦点还给输入框。 */
    | { type: "close_menu"; refocus?: boolean }
    /** 顶层帧已接手显示菜单。 */
    | { type: "menu_shown" }
    /** 把焦点移入本帧代为显示的菜单。 */
    | { type: "focus_menu" }
    /** 本帧有内容脚本吗。 */
    | { type: "ping" }
    /** 本帧有可见的密码框吗（弹窗填充选择目标帧）。 */
    | { type: "probe_login" }
    | { type: "menu_size"; height: number }
    | { type: "open_menu" }
    | { type: "show_bar" }
    | { type: "close_bar" };

  const ICON_SIZE = 20;
  const MENU_WIDTH = 320;

  let anchor: HTMLInputElement | null = null;
  let anchorKind: Kind = "login";
  /** 锚点获得焦点（或快捷键打开菜单）时所在的表单。生成的密码填入之前核对它没有变（第六轮评审 L6）。 */
  let anchorForm: HTMLFormElement | null = null;
  let icon: { host: HTMLElement; button: HTMLButtonElement } | null = null;
  interface Rect {
    left: number;
    top: number;
    right: number;
    bottom: number;
  }
  /** 页内菜单。`rect`：顶层帧代为显示时，子帧中的输入框在本页面中的位置。 */
  let menu: { host: HTMLElement; frame: HTMLIFrameElement; above: boolean | null; raises: number; rect?: Rect } | null = null;
  /**
   * 输入框在直接嵌在顶层页面中的 iframe 里时，菜单由顶层帧代为显示（iframe 的祖先带有透明度、滤镜或变形时，iframe 中的
   * 一切都会被可见性检测判为不可见，菜单在 iframe 中永远不能使用）。`shown`：顶层帧已接手。
   */
  let remote: { nonce: string; shown: boolean } | null = null;
  /** 顶层帧：处理过的定位随机数。每个只接受第一条消息。 */
  const located = new Set<string>();
  let bar: { host: HTMLElement; raises: number } | null = null;
  /** 页面在菜单之后打开顶层元素时，最多把菜单重新放到最上面几次（防止与页面无休止地互相抢）。 */
  const MAX_RAISES = 3;

  // ---- 字段识别

  /** 真正可见的字段：防止隐藏表单批量窃取凭据（docs/security.md §12）。 */
  function visible(el: HTMLElement): boolean {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.1;
  }

  const TEXTUAL = new Set(["text", "email", "tel", ""]);
  const TEXT_INPUTS = 'input[type="email"], input[type="text"], input[type="tel"], input:not([type])';
  const USER_HINT = /user|login|email|account|mail|phone|账号|帐号|用户|邮箱|手机/i;
  /** 搜索框：不是账号框，也不算作"范围内的其他字段"。 */
  const SEARCH_HINT = /search|搜索|查找/i;
  /** 按钮文字："看起来是登录"（下一步、继续也算：分步登录的第一步常用）。 */
  const LOGIN_ACTION = /登录|登入|下一步|继续|log\s*in|sign\s*in|next|continue/i;
  /** 只认登录本身的字样，用于区分登录与注册。 */
  const LOGIN_STRICT = /登录|登入|log\s*in|sign\s*in/i;
  const SIGNUP_ACTION = /注册|创建账号|创建帐号|sign\s*up|register|create\s+(an\s+)?account/i;
  /** 订阅一类的表单：单独的邮箱框不是账号框。 */
  const SUBSCRIBE_ACTION = /订阅|subscribe|newsletter/i;
  /** 页面标题或网址路径中的登录字样。 */
  const LOGIN_CONTEXT = /log\s*-?\s*in|sign\s*-?\s*in|signin|登录|登入/i;

  function autocomplete(el: HTMLInputElement): string[] {
    return (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  }

  /** 在 root 中查询，并递归进入开放的 shadow root（网页组件中的登录表单）。封闭的 shadow root 读不到。 */
  function deepQuery<T extends Element>(root: ParentNode, selector: string): T[] {
    const out = Array.from(root.querySelectorAll<T>(selector));
    for (const el of Array.from(root.querySelectorAll("*"))) {
      if (el.shadowRoot) out.push(...deepQuery<T>(el.shadowRoot, selector));
    }
    return out;
  }

  /** 字段所在的范围：表单，否则是它所在的文档或 shadow root。 */
  function scopeOfField(el: HTMLInputElement): ParentNode {
    return el.form ?? (el.getRootNode() as Document | ShadowRoot);
  }

  /**
   * 找密码框的范围。字段在 shadow root 中、而这个 shadow root 中没有密码框时（用户名与密码分别在两个网页组件中，
   * 如 Reddit），从宿主向外逐层找最近的、含有密码框的容器：最多 5 层，不到 body，不跨 iframe。找不到时仍是原来的范围，
   * 不会与页面上其他地方的密码框配对。
   */
  function loginScope(el: HTMLInputElement): ParentNode {
    const own = scopeOfField(el);
    if (!(own instanceof ShadowRoot) || passwordFields(own).length > 0) return own;
    let node: Element | null = own.host;
    for (let i = 0; i < 5 && node; i++) {
      const root: Node = node.getRootNode();
      node = node.parentElement ?? (root instanceof ShadowRoot ? root.host : null);
      if (!node || node === document.body || node === document.documentElement) break;
      if (passwordFields(node).length > 0) return node;
    }
    return own;
  }

  /** 字段所属的表单：穿过 shadow root，到最近的表单（输入框的 `form` 属性优先）；没有时为 `null`。 */
  function formOf(el: Element): HTMLFormElement | null {
    let node = el;
    for (;;) {
      const form = (node instanceof HTMLInputElement && node.form) || node.closest("form");
      if (form) return form;
      const root = node.getRootNode();
      if (!(root instanceof ShadowRoot)) return null;
      node = root.host;
    }
  }

  /** 字段外层的范围：所属的表单，没有表单时是文档。 */
  function outerScope(el: Element): ParentNode {
    return formOf(el) ?? (el.getRootNode() instanceof ShadowRoot ? document : (el.getRootNode() as Document));
  }

  /** 组合树（展开 shadow root 之后）中的先后：负数表示 a 在 b 之前。 */
  function composedCompare(a: Node, b: Node): number {
    if (a === b) return 0;
    const chain = (n: Node): Node[] => {
      const out = [n];
      for (let root = n.getRootNode(); root instanceof ShadowRoot; root = root.host.getRootNode()) out.unshift(root.host);
      return out;
    };
    const ca = chain(a);
    const cb = chain(b);
    for (let i = 0; ; i++) {
      const x = ca[i];
      const y = cb[i];
      if (x === undefined) return -1;
      if (y === undefined) return 1;
      if (x !== y) return x.compareDocumentPosition(y) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1;
    }
  }

  /** 字段的标签文字：<label> 与 aria-labelledby。 */
  function labelText(el: HTMLInputElement): string {
    const parts = Array.from(el.labels ?? [], (l) => l.textContent ?? "");
    const root = el.getRootNode() as Document | ShadowRoot;
    for (const id of (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).filter(Boolean)) {
      parts.push(root.getElementById(id)?.textContent ?? "");
    }
    return parts.join(" ");
  }

  function hintOf(el: HTMLInputElement): string {
    return [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? "", labelText(el)].join(" ");
  }

  function isSearch(el: HTMLInputElement): boolean {
    return (
      el.type === "search" ||
      el.closest('[role="search"]') !== null ||
      ["q", "query", "keyword", "wd"].includes(el.name) ||
      SEARCH_HINT.test([el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? ""].join(" "))
    );
  }

  /** 范围内可见按钮的文字。 */
  function actionTexts(root: ParentNode): string[] {
    return deepQuery<HTMLElement>(root, 'button, input[type="submit"], input[type="button"], [role="button"]')
      .filter(visible)
      .map((b) => `${b instanceof HTMLInputElement ? b.value : (b.textContent ?? "")} ${b.getAttribute("aria-label") ?? ""}`.trim())
      .filter((t) => t !== "");
  }

  /** 可以填写的字段：可见、没有禁用、不是只读。 */
  function editable(el: HTMLInputElement): boolean {
    return !el.disabled && !el.readOnly && visible(el);
  }

  function passwordFields(root: ParentNode): HTMLInputElement[] {
    const all = deepQuery<HTMLInputElement>(root, 'input[type="password"]').filter(editable);
    // 注册页的"新密码"留给保存与生成功能；只有它们时才退而使用
    const current = all.filter((el) => !autocomplete(el).includes("new-password"));
    return current.length > 0 ? current : all;
  }

  /**
   * 位于密码框之前的最后一个可见文本框：通常就是用户名。在密码框外层的表单（或文档）中按组合树的顺序找，
   * 用户名与密码分别在两个 shadow root 中时也能找到；跳过搜索框。
   */
  function usernameBefore(password: HTMLInputElement): HTMLInputElement | undefined {
    return deepQuery<HTMLInputElement>(outerScope(password), TEXT_INPUTS)
      .filter((el) => editable(el) && !isSearch(el) && composedCompare(el, password) < 0)
      .sort(composedCompare)
      .at(-1);
  }

  /**
   * 登录表单中被标为 new-password 的密码框（有的网站在登录页误用这个标注）：外层范围中唯一的可见密码框（没有
   * 确认框），并且按钮没有明确的注册字样（有注册按钮、却没有登录按钮）。两个以上的新密码框是注册或修改密码。
   */
  function loginLikeNewPassword(el: HTMLInputElement): boolean {
    const scope = outerScope(el);
    const all = deepQuery<HTMLInputElement>(scope, 'input[type="password"]').filter(editable);
    if (all.length !== 1 || all[0] !== el) return false;
    const actions = actionTexts(scope);
    return !(actions.some((t) => SIGNUP_ACTION.test(t)) && !actions.some((t) => LOGIN_STRICT.test(t)));
  }

  /**
   * 分步登录的第一步：没有密码框，只有一个账号框（用户名、邮箱或手机号）。外层范围中唯一的可见账号类文本框，
   * 看起来是账号（标注、类型或提示），并且看起来是登录（webauthn 标注、按钮文字、页面标题或网址路径），
   * 不是订阅一类的表单。只会填入用户名。
   */
  function loneIdentifier(el: HTMLInputElement, ac: string[], hint: string): boolean {
    if (isSearch(el)) return false;
    const identity =
      ac.includes("webauthn") || ac.includes("email") || ac.some((t) => t.startsWith("tel")) || el.type === "email" || USER_HINT.test(hint);
    if (!identity || SUBSCRIBE_ACTION.test(hint)) return false;
    const scope = outerScope(el);
    if (deepQuery<HTMLInputElement>(scope, TEXT_INPUTS).some((o) => o !== el && editable(o) && !isSearch(o))) return false;
    const actions = actionTexts(scope);
    if (actions.some((t) => SUBSCRIBE_ACTION.test(t))) return false;
    return (
      ac.includes("webauthn") ||
      actions.some((t) => LOGIN_ACTION.test(t)) ||
      LOGIN_CONTEXT.test(document.title) ||
      LOGIN_CONTEXT.test(location.pathname)
    );
  }

  /** 没有 autocomplete 标注的验证码框：名称或提示看起来像一次性密码。 */
  const OTP_HINT = /one.?time|otp|totp|2fa|mfa|two.?factor|verification.?code|auth.?code|security.?code|验证码|动态码|校验码/i;

  function classify(target: EventTarget | null): Kind | null {
    if (!(target instanceof HTMLInputElement) || target.disabled || target.readOnly) return null;
    const ac = autocomplete(target);
    if (ac.includes("one-time-code")) return "otp";
    // 新密码框（注册、修改密码）：给出生成的密码；登录页误标为 new-password 的唯一密码框仍按登录处理
    if (target.type === "password") return ac.includes("new-password") && !loginLikeNewPassword(target) ? "generate" : "login";
    if (!TEXTUAL.has(target.type) && target.type !== "number") return null;
    if (ac.includes("username")) return "login";
    const hint = hintOf(target);
    // 验证码框常标为数字输入、最多 8 位
    const short = target.maxLength > 0 && target.maxLength <= 8;
    if (OTP_HINT.test(hint) && (short || target.inputMode === "numeric" || target.type === "number" || target.type === "tel")) {
      return "otp";
    }
    if (target.type === "number") return null;
    // 与密码框同在一个表单中、看起来像用户名的文本框，或密码框之前的那个文本框
    const password = passwordFields(loginScope(target))[0];
    if (!password) return loneIdentifier(target, ac, hint) ? "login" : null;
    return USER_HINT.test(hint) || ac.includes("email") || usernameBefore(password) === target ? "login" : null;
  }

  // ---- 顶层宿主

  /** 一个置于顶层（popover）的宿主元素，内容在封闭的 shadow root 中。样式用 CSSOM 设置并标为 important。 */
  function topLayerHost(width: number, height: number): { host: HTMLElement; root: ShadowRoot } {
    const host = document.createElement("div");
    host.setAttribute("popover", "manual");
    const style: Record<string, string> = {
      position: "fixed",
      inset: "auto",
      margin: "0",
      padding: "0",
      border: "0",
      background: "transparent",
      overflow: "visible",
      width: `${width}px`,
      height: `${height}px`,
      opacity: "1",
      transform: "none",
      filter: "none",
      "pointer-events": "auto",
      "color-scheme": "normal",
    };
    for (const [k, v] of Object.entries(style)) host.style.setProperty(k, v, "important");
    const root = host.attachShadow({ mode: "closed" });
    document.documentElement.append(host);
    host.showPopover();
    return { host, root };
  }

  function place(host: HTMLElement, left: number, top: number): void {
    host.style.setProperty("left", `${Math.round(left)}px`, "important");
    host.style.setProperty("top", `${Math.round(top)}px`, "important");
  }

  // ---- 图标

  /** Keevo 标志中的盾形与钥匙孔（与 brand.ts 的 SHIELD_PATH、KEYHOLE_PATH 相同；内容脚本不是模块，不能导入）。 */
  function shieldGlyph(): SVGSVGElement {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 20 20");
    svg.setAttribute("width", "13");
    svg.setAttribute("height", "13");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "2");
    path.setAttribute("stroke-linejoin", "round");
    path.setAttribute("d", "M10 2.6 4.4 4.8v4.4c0 3.6 2.4 6.6 5.6 7.8 3.2-1.2 5.6-4.2 5.6-7.8V4.8L10 2.6Z");
    const keyhole = document.createElementNS(ns, "path");
    keyhole.setAttribute("fill", "currentColor");
    keyhole.setAttribute("d", "M10 7.2a1.4 1.4 0 1 1 0 2.8 1.4 1.4 0 1 1 0-2.8ZM9.4 9.4h1.2l.4 2.8H9Z");
    svg.append(path, keyhole);
    return svg;
  }

  function showIcon(field: HTMLInputElement): void {
    // 内容脚本不能使用模块导入：文字取自 _locales（按浏览器的界面语言）
    const label = chrome.i18n.getMessage(
      anchorKind === "otp" ? "fillOtpWithKeevo" : anchorKind === "generate" ? "generateWithKeevo" : "fillWithKeevo",
    );
    if (icon) {
      icon.button.setAttribute("aria-label", label);
      icon.button.title = label;
    }
    if (!icon) {
      const { host, root } = topLayerHost(ICON_SIZE, ICON_SIZE);
      const button = document.createElement("button");
      button.type = "button";
      button.setAttribute("aria-label", label);
      button.title = label;
      const s: Record<string, string> = {
        all: "initial",
        width: `${ICON_SIZE}px`,
        height: `${ICON_SIZE}px`,
        display: "grid",
        "place-items": "center",
        border: "0",
        "border-radius": "6px",
        // 设计令牌 accent.fill（内容脚本运行在网页中，不能引用 tokens.css）
        background: "#127F71",
        color: "#ffffff",
        cursor: "pointer",
        "box-shadow": "0 1px 2px rgba(0,0,0,.25)",
      };
      for (const [k, v] of Object.entries(s)) button.style.setProperty(k, v);
      button.append(shieldGlyph());
      // 按下时阻止默认行为，避免输入框失去焦点、图标随之消失
      button.addEventListener("mousedown", (e) => e.preventDefault());
      button.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        if (menu || remote) closeMenu(true);
        else void openMenu();
      });
      root.append(button);
      icon = { host, button };
    }
    positionIcon(field);
  }

  function positionIcon(field: HTMLInputElement): void {
    if (!icon) return;
    const r = field.getBoundingClientRect();
    place(icon.host, r.right - ICON_SIZE - 6, r.top + (r.height - ICON_SIZE) / 2);
  }

  function hideIcon(): void {
    icon?.host.remove();
    icon = null;
  }

  // ---- 页内菜单

  /** 打开页内菜单。`inFrame`：即使在直接嵌在顶层页面中的 iframe 里，也在本帧中显示（顶层帧没有接手时）。 */
  async function openMenu(inFrame = false): Promise<void> {
    if (!anchor || menu || remote) return;
    const field = anchor;
    const child = !inFrame && window !== window.top && window.parent === window.top;
    const b = field.getBoundingClientRect();
    const r = (await chrome.runtime.sendMessage({
      type: "inline_open",
      kind: anchorKind,
      ...(child ? { frame: true, rect: { left: b.left, top: b.top, right: b.right, bottom: b.bottom } } : {}),
    })) as { ok?: boolean; nonce?: string } | undefined;
    if (!r?.ok || anchor !== field) return;
    if (r.nonce) {
      // 请顶层帧代为显示：它凭消息的来源窗口（由浏览器填写，页面无法伪造）找到本帧的 iframe 元素，再凭随机数向
      // Service Worker 接手。页面拦下了消息或找不到 iframe 元素时，改在本帧中显示
      const nonce = r.nonce;
      remote = { nonce, shown: false };
      window.parent.postMessage({ keevoLocate: nonce }, "*");
      setTimeout(async () => {
        if (remote?.nonce !== nonce || remote.shown) return;
        remote = null;
        await chrome.runtime.sendMessage({ type: "inline_close" }).catch(() => undefined);
        void openMenu(true);
      }, 1000);
      return;
    }
    showMenu();
  }

  /** 顶层帧：子帧中的输入框请求代为显示菜单。 */
  async function openFrameMenu(nonce: string, owner: HTMLIFrameElement): Promise<void> {
    const r = (await chrome.runtime.sendMessage({ type: "inline_locate", nonce })) as { ok?: boolean; rect?: Rect } | undefined;
    if (!r?.ok || !r.rect) return;
    if (menu) closeMenu(false, false);
    // 输入框的位置加上 iframe 内容区（边框与内边距之内）在本页面中的位置
    const box = owner.getBoundingClientRect();
    const style = getComputedStyle(owner);
    const x = box.left + owner.clientLeft + (parseFloat(style.paddingLeft) || 0);
    const y = box.top + owner.clientTop + (parseFloat(style.paddingTop) || 0);
    showMenu({ left: x + r.rect.left, top: y + r.rect.top, right: x + r.rect.right, bottom: y + r.rect.bottom });
  }

  function showMenu(rect?: Rect): void {
    const { host, root } = topLayerHost(MENU_WIDTH, 120);
    const frame = document.createElement("iframe");
    frame.src = chrome.runtime.getURL("menu.html");
    frame.title = "Keevo";
    frame.setAttribute("allow", "");
    for (const [k, v] of Object.entries({
      all: "initial",
      display: "block",
      width: "100%",
      height: "100%",
      border: "0",
      "border-radius": "10px",
      "box-shadow": "0 8px 24px rgba(0,0,0,.18), 0 0 0 1px rgba(0,0,0,.08)",
      "color-scheme": "normal",
      background: "transparent",
    })) {
      frame.style.setProperty(k, v);
    }
    root.append(frame);
    menu = { host, frame, above: null, raises: 0, ...(rect ? { rect } : {}) };
    positionMenu(120);
    frame.addEventListener("load", () => frame.contentWindow?.focus(), { once: true });
  }

  function positionMenu(height: number): void {
    if (!menu) return;
    const r = menu.rect ?? anchor?.getBoundingClientRect();
    if (!r) return;
    const left = Math.min(Math.max(8, r.left), Math.max(8, innerWidth - MENU_WIDTH - 8));
    const below = innerHeight - 8 - (r.bottom + 4);
    const above = r.top - 4 - 8;
    // 第一次摆放时决定放在输入框下方还是上方：下方放得下就放下方，否则放空间更大的一侧；之后改变高度也不再翻转
    // （避免菜单在用户眼前跳动）
    menu.above ??= height > below && above > below;
    // 高度不超出可用的空间，放不下的内容在菜单内滚动：嵌在矮小 iframe 中的登录框（如阿里云），菜单超出 iframe 的
    // 部分会被裁掉，从不"完全可见"，点击防护也就一直不放行
    const fitted = Math.min(height, Math.max(menu.above ? above : below, 60));
    const top = menu.above ? r.top - fitted - 4 : r.bottom + 4;
    menu.host.style.setProperty("height", `${fitted}px`, "important");
    place(menu.host, left, top);
  }

  /**
   * 关闭菜单。`notify`：告诉 Service Worker，由它删除会话、关闭另一帧中的部分；收到它发来的关闭消息时不再回告。
   * 顶层帧代为显示的菜单关闭时不移动焦点：输入框不在本帧中，由它所在的帧处理。
   */
  function closeMenu(refocus: boolean, notify = true): void {
    if (!menu && !remote) return;
    const forChild = menu?.rect !== undefined;
    menu?.host.remove();
    menu = null;
    remote = null;
    if (notify) void chrome.runtime.sendMessage({ type: "inline_close" });
    if (refocus && !forChild) anchor?.focus();
  }

  // ---- 填充

  function setValue(el: HTMLInputElement, value: string): void {
    // 用原型上的 setter 赋值，React 等框架受控的输入框才能感知变化
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(m: FillMessage): FillOutcome {
    // 用户选择条目之后、凭据送达之前，页面可能已经跳转到其他网站
    if (location.origin !== m.origin) return "origin_changed";
    if (m.kind === "otp") {
      if (!m.anchored || !anchor || !editable(anchor) || !m.totp) return "no_field";
      setValue(anchor, m.totp);
      return "filled";
    }
    let password: HTMLInputElement | undefined;
    let username: HTMLInputElement | undefined;
    if (m.anchored && anchor && editable(anchor)) {
      if (anchor.type === "password") password = anchor;
      else username = anchor;
      password ??= passwordFields(loginScope(anchor))[0];
      if (password && !username) username = usernameBefore(password);
    } else {
      password = passwordFields(document)[0];
      if (password) username = usernameBefore(password);
    }
    // 分步登录（先输入用户名，下一页再输入密码）：这一步只填用户名
    if (!password && !(m.anchored && username)) return "no_password_field";
    if (username && m.username) setValue(username, m.username);
    if (password) setValue(password, m.password);
    return "filled";
  }

  /**
   * 填入生成的密码：注册或修改密码的表单。优先填标为 new-password 的框；没有标注时，两个密码框是"密码 + 确认"，
   * 三个以上是"当前 + 新 + 确认"（跳过第一个）。不标记为"刚由 Keevo 填入"，提交后照常询问是否保存。
   */
  function fillNewPassword(m: FillNewPasswordMessage): FillOutcome {
    if (location.origin !== m.origin) return "origin_changed";
    if (m.anchored) {
      // 只填锚点所在表单的新密码框（第六轮评审 L6）：锚点仍在页面中、仍是可编辑的密码框，所属表单与打开菜单时
      // 相同。锚点是新密码框时，同一表单中标为新密码的框（新密码与确认）一起填；否则、以及没有表单时，只填锚点
      if (!anchor || !anchor.isConnected || anchor.type !== "password" || !editable(anchor)) return "no_password_field";
      const form = formOf(anchor);
      if (form !== anchorForm) return "no_password_field";
      const fresh = form
        ? deepQuery<HTMLInputElement>(form, 'input[type="password"]').filter(
            (el) => editable(el) && formOf(el) === form && autocomplete(el).includes("new-password"),
          )
        : [];
      const targets = fresh.includes(anchor) ? fresh : [anchor];
      for (const el of targets) setValue(el, m.password);
      return "filled";
    }
    const all = deepQuery<HTMLInputElement>(document, 'input[type="password"]').filter(editable);
    const fresh = all.filter((el) => autocomplete(el).includes("new-password"));
    const targets = fresh.length > 0 ? fresh : all.length >= 3 ? all.slice(1) : all;
    if (targets.length === 0) return "no_password_field";
    for (const el of targets) setValue(el, m.password);
    return "filled";
  }

  // ---- 保存：检测登录表单的提交（只在标准模式下有内容脚本时工作）

  /** 提交时表单中的凭据。修改密码的表单取新密码。 */
  function captured(root: ParentNode): { username: string; password: string; change: boolean } | null {
    const all = deepQuery<HTMLInputElement>(root, 'input[type="password"]').filter((el) => el.value !== "");
    if (all.length === 0) return null;
    // 登录页误标为 new-password 的唯一密码框不算修改密码
    const fresh = all.filter(
      (el) => autocomplete(el).includes("new-password") && !(all.length === 1 && loginLikeNewPassword(el)),
    );
    const change = fresh.length > 0 || all.length >= 2;
    // 注册表单常有"确认密码"，修改密码表单是"当前 / 新 / 确认"：取新密码
    let password = all[0];
    if (fresh.length > 0) password = fresh[0];
    else if (all.length >= 3) password = all[1];
    else if (all.length === 2) password = all[all.length - 1];
    if (!password) return null;
    const first = all[0] as HTMLInputElement;
    const named = deepQuery<HTMLInputElement>(root, "input").find(
      (el) => autocomplete(el).includes("username") && el.value !== "",
    );
    const user = named ?? usernameBefore(first);
    return { username: user?.value.trim() ?? "", password: password.value, change };
  }

  let lastSubmit = "";
  function submitted(root: ParentNode): void {
    const creds = captured(root);
    if (!creds) {
      // 分步登录的第一步：只有用户名
      const user = Array.from(root.querySelectorAll<HTMLInputElement>("input")).find(
        (el) =>
          TEXTUAL.has(el.type) &&
          (autocomplete(el).includes("username") || autocomplete(el).includes("email") || el.type === "email") &&
          el.value !== "",
      );
      if (user) void chrome.runtime.sendMessage({ type: "username_step", username: user.value.trim() });
      return;
    }
    // 同一次提交可能同时触发点击、回车与 submit 事件
    const key = `${creds.username}\u0000${creds.password}`;
    if (key === lastSubmit) return;
    lastSubmit = key;
    setTimeout(() => {
      if (lastSubmit === key) lastSubmit = "";
    }, 2000);
    void chrome.runtime.sendMessage({ type: "submitted", ...creds });
  }

  function scopeOf(el: Element): ParentNode {
    return el.closest("form") ?? document;
  }

  document.addEventListener(
    "submit",
    (e) => {
      if (e.target instanceof HTMLFormElement) submitted(e.target);
    },
    true,
  );
  // 不用 <form> 的单页应用：点击提交按钮、在密码框中按回车
  const SUBMIT_TEXT = /登录|登入|注册|继续|下一步|提交|保存|log\s*in|sign\s*(in|up)|continue|next|submit|save/i;
  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted) return;
      const target = e.composedPath()[0];
      if (!(target instanceof Element)) return;
      const button = target.closest<HTMLElement>('button, input[type="submit"], [role="button"]');
      if (!button) return;
      const isSubmit =
        (button instanceof HTMLButtonElement && button.type === "submit" && button.form !== null) ||
        (button instanceof HTMLInputElement && button.type === "submit") ||
        SUBMIT_TEXT.test(button.textContent ?? (button instanceof HTMLInputElement ? button.value : ""));
      if (isSubmit) submitted(scopeOf(button));
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
      if (e.target.type === "password" || classify(e.target) === "login") submitted(scopeOf(e.target));
    },
    true,
  );

  // ---- 保存栏（顶层帧）

  function showBar(): void {
    if (bar || window !== window.top) return;
    const width = Math.min(500, innerWidth - 16);
    const { host, root } = topLayerHost(width, 56);
    const frame = document.createElement("iframe");
    frame.src = chrome.runtime.getURL("bar.html");
    frame.title = "Keevo";
    for (const [k, v] of Object.entries({
      all: "initial",
      display: "block",
      width: "100%",
      height: "100%",
      border: "0",
      "border-radius": "10px",
      "box-shadow": "0 8px 24px rgba(0,0,0,.18), 0 0 0 1px rgba(0,0,0,.08)",
      "color-scheme": "normal",
    })) {
      frame.style.setProperty(k, v);
    }
    root.append(frame);
    place(host, (innerWidth - width) / 2, 12);
    bar = { host, raises: 0 };
  }

  function closeBar(): void {
    bar?.host.remove();
    bar = null;
  }

  // 提交后页面跳转：新页面加载时询问是否有待显示的保存栏
  if (window === window.top) {
    void chrome.runtime.sendMessage({ type: "offer_query" }).then(
      (r: { show?: boolean } | undefined) => {
        if (r?.show) showBar();
      },
      () => undefined,
    );
  }

  /** 当前获得焦点的元素，进入开放的 shadow root。 */
  function deepActive(): Element | null {
    let el = document.activeElement;
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
    return el;
  }

  // ---- 事件

  /** 聚焦时还不可见的输入框，过这么久再看（毫秒）。 */
  const REVEAL_CHECKS_MS = [250, 600];

  /**
   * 有的网站在聚焦之后才让输入框淡入（浮动标签：聚焦前输入框是透明的，上面盖着标签文字，如 Udemy）。聚焦时不可见的
   * 输入框稍后再看两次，那时仍是焦点且已经可见才显示图标。只是把判断推后，可见性的要求不变：一直透明的输入框
   * 不显示图标，也不填充（docs/security.md §12）。
   */
  function showIconOnceRevealed(field: HTMLInputElement): void {
    for (const delay of REVEAL_CHECKS_MS) {
      setTimeout(() => {
        if (anchor === field && deepActive() === field && !icon && visible(field)) showIcon(field);
      }, delay);
    }
  }

  document.addEventListener(
    "focusin",
    (e) => {
      // 焦点在开放的 shadow root 中时，e.target 被改写为宿主元素：取事件路径上的第一个元素
      const target = e.composedPath()[0] ?? e.target;
      const kind = classify(target);
      if (!kind) return;
      if (menu && target !== anchor) closeMenu(false);
      anchor = target as HTMLInputElement;
      anchorForm = formOf(anchor);
      anchorKind = kind;
      if (visible(anchor)) showIcon(anchor);
      else showIconOnceRevealed(anchor);
    },
    true,
  );
  document.addEventListener(
    "focusout",
    () => {
      // 焦点进入菜单（iframe）时保留图标；稍后再判断，等新的焦点落定
      setTimeout(() => {
        if (!menu && !remote && deepActive() !== anchor) hideIcon();
      }, 150);
    },
    true,
  );
  // 页面中的按下都在菜单之外（菜单内的事件留在扩展的 iframe 中）；图标自己处理开关
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (!(menu || remote) || !e.isTrusted || (icon && e.composedPath().includes(icon.host))) return;
      closeMenu(false);
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || !anchor || e.composedPath()[0] !== anchor) return;
      if (e.key === "Escape" && (menu || remote)) closeMenu(true);
      // 在字段中按 ↓：菜单已打开时把焦点移入菜单（顶层帧代为显示时请它移入）；字段为空时打开菜单。
      // 字段有内容时不拦截，留给浏览器自带的自动填充下拉
      if (e.key === "ArrowDown" && icon && (menu || remote || anchor.value === "")) {
        e.preventDefault();
        if (menu) menu.frame.contentWindow?.focus();
        else if (remote) void chrome.runtime.sendMessage({ type: "inline_focus" });
        else void openMenu();
      }
    },
    true,
  );
  // 页面在菜单之后打开自己的顶层元素（popover、模态对话框）时，即使不重叠，它铺满视口的 ::backdrop
  // 也会让菜单被判为不可见（IntersectionObserver v2 不区分透明）。把菜单重新放到顶层最上面；
  // 页面反复抢回顶层时停止，菜单保持不可用，点击不会填充。toggle 不冒泡，但捕获阶段能收到。
  document.addEventListener(
    "toggle",
    (e) => {
      if ((e as ToggleEvent).newState !== "open") return;
      if (e.target === menu?.host || e.target === icon?.host || e.target === bar?.host) return;
      for (const surface of [bar, menu]) {
        if (!surface || surface.raises >= MAX_RAISES) continue;
        surface.raises += 1;
        surface.host.hidePopover();
        surface.host.showPopover();
      }
      if (menu && document.activeElement === menu.host) menu.frame.contentWindow?.focus();
    },
    true,
  );

  const reposition = (): void => {
    if (anchor && icon) positionIcon(anchor);
    if (menu || remote) closeMenu(false);
  };
  addEventListener("scroll", reposition, true);
  addEventListener("resize", reposition);

  // 顶层帧：直接嵌在本页面中的 iframe 请求代为显示菜单。消息的来源窗口由浏览器填写，页面无法伪造；先到的消息
  // 才算数（页面看不到随机数之前无法抢先）。随机数由 Service Worker 核对，每个只用一次
  if (window === window.top) {
    addEventListener("message", (e) => {
      const nonce = (e.data as { keevoLocate?: unknown } | null)?.keevoLocate;
      if (typeof nonce !== "string" || located.has(nonce) || !e.source) return;
      located.add(nonce);
      const owner = deepQuery<HTMLIFrameElement>(document, "iframe").find((f) => f.contentWindow === e.source);
      if (owner) void openFrameMenu(nonce, owner);
    });
  }

  chrome.runtime.onMessage.addListener((m: Incoming, sender, sendResponse) => {
    // 只接受本扩展的 Service Worker
    if (sender.id !== chrome.runtime.id || sender.tab) return false;
    switch (m.type) {
      case "fill": {
        const outcome = fill(m);
        if (outcome === "filled") closeMenu(false);
        sendResponse(outcome);
        return false;
      }
      case "fill_new_password":
        sendResponse(fillNewPassword(m));
        return false;
      case "close_menu":
        closeMenu(m.refocus === true, false);
        return false;
      case "menu_shown":
        if (remote) remote.shown = true;
        return false;
      case "focus_menu":
        menu?.frame.contentWindow?.focus();
        return false;
      case "ping":
        sendResponse("pong");
        return false;
      case "probe_login":
        sendResponse(passwordFields(document).length > 0);
        return false;
      case "menu_size":
        positionMenu(Math.min(Math.max(Math.round(m.height), 60), 360));
        return false;
      case "show_bar":
        showBar();
        return false;
      case "close_bar":
        closeBar();
        return false;
      case "open_menu": {
        // 快捷键：用户按下快捷键时焦点所在的字段
        const focused = deepActive();
        const kind = document.hasFocus() ? classify(focused) : null;
        if (kind) {
          anchor = focused as HTMLInputElement;
          anchorForm = formOf(anchor);
          anchorKind = kind;
          showIcon(anchor);
          void openMenu();
        }
        sendResponse(kind !== null);
        return false;
      }
    }
    return false;
  });
})();
