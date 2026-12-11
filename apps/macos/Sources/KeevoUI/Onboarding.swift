// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 首次使用（docs/ux.md §3.1，设计稿"macOS · 首次使用（完整流程）与主密码练习"）：
// 欢迎（三项承诺，创建或导入）→ ① 主密码（实时强度，推荐生成的口令短语）→ ② 应急包（PDF：保存或打印，勾选后继续）
// → ③ Touch ID → ④ 连接浏览器 → ⑤ 完成页三个下一步。之后第 3 天、第 7 天与每月提醒练习一次主密码。
// 应急包也可以在"设置 → 安全"中重新保存（先重新验证）。

import AppKit
import CoreImage.CIFilterBuiltins
import KeevoKit
import PDFKit
import SwiftUI

/// 首次使用的步骤。账户在"主密码"一步之后创建，之后的步骤记在偏好中：中途锁定或退出后，解锁时接着进行。
enum OnboardingStep: String {
    case welcome, password, kit, touchID, browser, done

    /// 圆点进度中的位置（欢迎页不显示）。
    var index: Int? {
        switch self {
        case .welcome: nil
        case .password: 0
        case .kit: 1
        case .touchID: 2
        case .browser: 3
        case .done: 4
        }
    }
}

// MARK: - 模型

extension AppModel {
    private static let onboardingKey = "onboarding.step"

    /// 账户创建之后、首次使用完成之前的步骤（中途锁定或退出时，解锁后接着进行）。
    var savedOnboardingStep: OnboardingStep? {
        get { UserDefaults.standard.string(forKey: Self.onboardingKey).flatMap(OnboardingStep.init(rawValue:)) }
        set { UserDefaults.standard.set(newValue?.rawValue, forKey: Self.onboardingKey) }
    }

    func goToOnboarding(_ step: OnboardingStep) {
        onboardingStep = step
        if step != .welcome, step != .password { savedOnboardingStep = step }
    }

    /// 完成首次使用。`then` 为完成页上选择的下一步。
    func finishOnboarding(then next: MainRequestAfterOnboarding? = nil) {
        onboardingStep = nil
        savedOnboardingStep = nil
        pendingSecretKey = nil
        pendingKitPassword = nil
        PracticeSchedule.start()
        switch next {
        case .importData: showingImport = true
        case .browser: openSettings(page: .browser)
        case .sshAgent: openSettings(page: .developer)
        case nil: break
        }
    }

    func openSettings(page: SettingsView.Page) {
        requestedSettingsPage = page
        NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
    }
}

/// 完成页的三个下一步。
enum MainRequestAfterOnboarding { case importData, browser, sshAgent }

// MARK: - 外框

struct OnboardingFlow: View {
    @Environment(AppModel.self) private var model
    /// 主密码只在流程中短暂保留：开启 Touch ID 时还要用一次，之后清除。
    @ViewState private var password = ""

    var body: some View {
        let step = model.onboardingStep ?? .welcome
        ZStack(alignment: .top) {
            KV.Colors.bgCanvas.ignoresSafeArea()
            if let index = step.index {
                StepDots(active: index, total: 5).padding(.top, 18)
            }
            ScrollView {
                VStack(spacing: 20) {
                    switch step {
                    case .welcome: WelcomeStep()
                    case .password: PasswordStep(password: $password)
                    case .kit: KitStep()
                    case .touchID: TouchIDStep(password: $password)
                    case .browser: BrowserStep()
                    case .done: DoneStep()
                    }
                }
                .frame(width: 400)
                .padding(.top, 52)
                .padding(.bottom, 32)
                .frame(maxWidth: .infinity)
            }
        }
        .onChange(of: step) { if step == .done || step == .browser { password = "" } }
    }
}

struct StepDots: View {
    let active: Int
    let total: Int

    var body: some View {
        HStack(spacing: 6) {
            ForEach(0 ..< total, id: \.self) { i in
                Capsule()
                    .fill(i <= active ? KV.Colors.accentFill : KV.Colors.borderSubtle)
                    .frame(width: i == active ? 18 : 6, height: 6)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("第 {} 步，共 {} 步", "\(active + 1)", "\(total)"))
    }
}

private struct Headline: View {
    let title: String
    let subtitle: String

    var body: some View {
        VStack(spacing: 8) {
            Text(title)
                .font(.system(size: 24, weight: .bold))
                .foregroundStyle(KV.Colors.fgPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle)
                .font(KV.Typography.body)
                .foregroundStyle(KV.Colors.fgSecondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: - 欢迎

private struct WelcomeStep: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        BrandLogo(size: 72)
        Headline(title: tr("欢迎使用 Keevo"), subtitle: tr("开源、只在你的设备上的密码管理器。"))
        VStack(alignment: .leading, spacing: 12) {
            promise("internaldrive", tr("数据只保存在这台 Mac 上"), tr("加密后存放在本机，Keevo 没有服务器。"))
            promise("eye.slash", tr("没有人能读取，包括我们"), tr("只有你的主密码与这台 Mac 上的账户密钥能解开它。"))
            promise("chevron.left.forwardslash.chevron.right", tr("代码完全开源"), tr("任何人都可以检查 Keevo 是否如实做到这些。"))
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KV.Colors.bgSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        VStack(spacing: 8) {
            Button(tr("创建新的保险库")) {
                model.importAfterOnboarding = false
                model.goToOnboarding(.password)
            }
            .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
            .keyboardShortcut(.defaultAction)
            Button(tr("从其他密码管理器导入")) {
                // 导入需要先有保险库：设置主密码后，完成页直接打开导入
                model.importAfterOnboarding = true
                model.goToOnboarding(.password)
            }
            .buttonStyle(KVButtonStyle(kind: .secondary, fullWidth: true))
        }
        Text(tr("加入已有账户将在后续版本提供"))
            .font(KV.Typography.footnote)
            .foregroundStyle(KV.Colors.fgTertiary)
    }

    private func promise(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: KV.Space.s3) {
            Image(systemName: symbol)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(KV.Colors.accentFg)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(KV.Typography.bodyStrong).foregroundStyle(KV.Colors.fgPrimary)
                Text(detail).font(KV.Typography.footnote).foregroundStyle(KV.Colors.fgSecondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - ① 主密码

/// 主密码的要求：至少 10 个字符，强度至少"一般"（不是常见密码或其简单变体）。
enum MasterPasswordRule {
    static let minLength = 10

    static func problem(_ password: String, strength: PasswordStrengthInfo?) -> String? {
        if password.count < minLength { return tr("至少 {} 个字符", "\(minLength)") }
        if let s = strength, s.score < 2 {
            return SecurityText.warning(s.warning, s.warningDetail).map { tr("太容易猜到：{}", "\($0)") } ?? tr("太容易猜到，换一个更长、更随机的")
        }
        return nil
    }
}

/// 强度条：四段与文字（docs/ux.md §8：颜色之外还有文字）。
struct MasterStrengthMeter: View {
    let strength: PasswordStrengthInfo?

    var body: some View {
        let (level, label, color) = strength.map { SecurityText.strengthLabel($0.score) } ?? (0, "", KV.Colors.fgTertiary)
        HStack(spacing: 6) {
            ForEach(0 ..< 4, id: \.self) { i in
                Capsule().fill(i < level ? color : KV.Colors.bgSunken).frame(height: 4)
            }
            Text(label)
                .font(KV.Typography.footnote.weight(.semibold))
                .foregroundStyle(color)
                .frame(minWidth: 28, alignment: .trailing)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label.isEmpty ? tr("强度：未输入") : tr("强度：{}", "\(label)"))
    }
}

private struct PasswordStep: View {
    @Environment(AppModel.self) private var model
    @Binding var password: String
    @ViewState private var confirm = ""
    @ViewState private var reveal = false
    /// 由生成器生成时的熵（比特）；手动输入或修改后为 nil。
    @ViewState private var generatedBits: Double?
    @ViewState private var generatedValue = ""
    @ViewState private var estimator = StrengthEstimator()
    @FocusState private var focus: Field?

    private enum Field { case password, confirm }

    private var strength: PasswordStrengthInfo? { estimator.strength(for: password) }
    private var problem: String? { MasterPasswordRule.problem(password, strength: strength) }
    /// 强度还没算出时不能继续：否则太弱的主密码可能在估计完成前被提交。
    private var canContinue: Bool {
        problem == nil && estimator.isCurrent(for: password) && confirm == password && !model.busy
    }

    var body: some View {
        Headline(title: tr("设置主密码"), subtitle: tr("建议用几个随机的词组成一句话"))
        VStack(alignment: .leading, spacing: 10) {
            LabeledInput(label: tr("主密码"), focused: focus == .password) {
                HStack {
                    Group {
                        if reveal {
                            TextField("", text: $password)
                        } else {
                            SecureField("", text: $password)
                        }
                    }
                    .focused($focus, equals: .password)
                    .font(reveal ? KV.Typography.mono : KV.Typography.body)
                    Button { reveal.toggle() } label: {
                        Image(systemName: reveal ? "eye.slash" : "eye").foregroundStyle(KV.Colors.fgSecondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(reveal ? tr("隐藏主密码") : tr("显示主密码"))
                }
            }
            MasterStrengthMeter(strength: strength)
            if let detail {
                Text(detail)
                    .font(KV.Typography.caption)
                    .foregroundStyle(problem != nil && !password.isEmpty ? KV.Colors.statusWarningFg : KV.Colors.fgSecondary)
            }
            Button { generate() } label: { Label(tr("换一个生成的口令短语"), systemImage: "wand.and.stars") }
                .buttonStyle(.kvLink)
            LabeledInput(label: tr("再输入一次"), hint: confirm.isEmpty || confirm == password ? nil : tr("两次输入不一致"), focused: focus == .confirm) {
                SecureField("", text: $confirm)
                    .focused($focus, equals: .confirm)
                    .onSubmit(create)
            }
        }
        Banner(kind: .warning, message: tr("忘记主密码又丢了应急包，数据就无法恢复，Keevo 也无法帮你重置"))
        Button(action: create) {
            HStack(spacing: KV.Space.s2) {
                if model.busy { ProgressView().controlSize(.small).tint(.white) }
                Text(model.busy ? tr("正在创建保险库…") : tr("继续"))
            }
        }
        .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
        .keyboardShortcut(.defaultAction)
        .disabled(!canContinue)
        HStack {
            Button(tr("返回")) { model.goToOnboarding(.welcome) }.buttonStyle(.kvLink)
        }
        ErrorText()
            .onAppear { focus = .password }
            .onChange(of: password) { if password != generatedValue { generatedBits = nil } }
            .onChange(of: password, initial: true) { estimator.update(password) { passwordStrength(password: $0) } }
    }

    /// 强度条下的说明：还差什么，或生成的口令短语的构成；够强时不显示（强度条上已经写着级别）。
    private var detail: String? {
        if password.isEmpty { return tr("至少 {} 个字符", "\(MasterPasswordRule.minLength)") }
        if generatedBits != nil { return tr("4 个随机单词") }
        return problem
    }

    private func generate() {
        guard let g = try? generatePassword(recipe: .passphrase(words: 4, separator: "-", capitalize: false, includeNumber: false)) else { return }
        generatedValue = g.value.expose()
        password = generatedValue
        generatedBits = g.entropyBits
        reveal = true
        confirm = ""
        focus = .confirm
    }

    private func create() {
        guard canContinue else { return }
        Task {
            await model.createAccount(password: password)
            if model.phase == .unlocked { model.goToOnboarding(.kit) }
        }
    }
}

// MARK: - ② 应急包

struct KitStep: View {
    @Environment(AppModel.self) private var model
    @ViewState private var saved = false
    @ViewState private var asking = false
    /// 把主密码印在应急包上：默认不勾选，也不记住上次的选择。
    @ViewState private var includePassword: Bool

    init(includePassword: Bool = false) {
        _includePassword = ViewState(initialValue: includePassword)
    }

    var body: some View {
        let password = KitPassword(include: includePassword, verified: model.pendingKitPassword)
        Headline(title: tr("保存你的应急包"), subtitle: tr("在新设备上登录或从备份恢复时需要它"))
        if let key = model.pendingSecretKey {
            KitPreview(secretKey: key.expose(), password: password)
            KitPasswordChoice(include: $includePassword, reentryHint: tr("印上主密码前，请再输入一次"))
            KitActions(secretKey: key, accountId: model.accountId, password: password)
        } else {
            // 中途锁定或退出过：内存中的账户密钥已清除，验证后重新取出
            Banner(kind: .info, message: tr("验证身份后显示账户密钥"))
            Button(tr("显示应急包…")) { asking = true }
                .buttonStyle(KVButtonStyle(kind: .secondary, fullWidth: true))
        }
        VStack(alignment: .leading, spacing: 8) {
            NumberedStep(n: 1, text: tr("打印出来，或抄写账户密钥。"))
            NumberedStep(n: 2, text: includePassword ? tr("存放在只有你能拿到的地方。") : tr("和主密码分开存放在安全的地方。"))
            NumberedStep(n: 3, text: tr("打印后删除保存的 PDF，不要截图或存进云端笔记"))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        Toggle(tr("我已妥善保存应急包"), isOn: $saved)
            .toggleStyle(.checkbox)
            .font(KV.Typography.body)
            .frame(maxWidth: .infinity, alignment: .leading)
        Button(tr("继续")) {
            // 之后的步骤不再需要（开启 Touch ID 用的是上一步保留的主密码）
            model.pendingKitPassword = nil
            model.goToOnboarding(model.touchIDAvailable ? .touchID : .browser)
        }
            .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
            .keyboardShortcut(.defaultAction)
            .disabled(!saved || model.pendingSecretKey == nil)
            .sheet(isPresented: $asking) {
                ReverifySheet(title: tr("显示应急包"), message: tr("请先确认是你本人。"), confirmTitle: tr("显示")) { password in
                    await model.revealEmergencyKit(password: password)
                }
            }
    }
}

struct NumberedStep: View {
    let n: Int
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: KV.Space.s2) {
            Text("\(n)")
                .font(KV.Typography.caption.weight(.semibold))
                .foregroundStyle(KV.Colors.accentFg)
                .frame(width: 18, height: 18)
                .background(KV.Colors.accentSubtle, in: Circle())
            Text(text).font(KV.Typography.body).foregroundStyle(KV.Colors.fgPrimary)
        }
    }
}

/// 应急包上的主密码（设计稿"Keevo 应急包：填入主密码"）：不印（留出书写处）、勾选了但还没有核对、可以印出。
enum KitPassword: Equatable {
    case blank
    case pending
    case ready(String)

    /// `verified`：已核对过的主密码（新建账户时设置的，或刚用主密码验证的）。太长印不下时仍算没有准备好。
    init(include: Bool, verified: String?) {
        if !include {
            self = .blank
        } else if let verified, EmergencyKit.canPrint(verified) {
            self = .ready(verified)
        } else {
            self = .pending
        }
    }

    /// 印在 PDF 上的主密码；不印时为 nil。
    var printed: String? {
        if case .ready(let password) = self { password } else { nil }
    }

    /// 能否保存或打印：勾选了但还没有核对通过时不能。
    var canOutput: Bool { self != .pending }
}

/// 应急包的预览（设计稿）：二维码、名称、内容与账户密钥；勾选印上主密码时多一行主密码（只显示圆点）。
struct KitPreview: View {
    let secretKey: String
    var password: KitPassword = .blank

    var body: some View {
        HStack(spacing: 14) {
            if let qr = EmergencyKit.qrImage(secretKey) {
                Image(nsImage: qr)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 64, height: 64)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(tr("Keevo 应急包 · PDF")).font(KV.Typography.bodyStrong)
                Text(password == .blank ? tr("账户密钥、二维码、账户 ID 与主密码书写处") : tr("账户密钥、二维码、账户 ID 与主密码"))
                    .font(KV.Typography.footnote)
                    .foregroundStyle(KV.Colors.fgSecondary)
                // 数字与字母分色，便于抄写（docs/ux.md §5）
                classifiedText(secretKey, font: KV.Typography.mono)
                    .font(KV.Typography.mono)
                    .textSelection(.enabled)
                if password != .blank {
                    HStack(alignment: .firstTextBaseline, spacing: KV.Space.s2) {
                        Text(tr("主密码")).font(KV.Typography.caption).foregroundStyle(KV.Colors.fgSecondary)
                        if password.printed != nil {
                            // 不显示主密码本身，也不透露长度
                            Text(verbatim: "••••••••••••").font(KV.Typography.mono).tracking(1)
                        } else {
                            Text(tr("核对后印上")).font(KV.Typography.footnote).foregroundStyle(KV.Colors.fgSecondary)
                        }
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(password.printed != nil ? tr("主密码：将印在应急包上") : tr("主密码：核对后印上"))
                }
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(KV.Colors.borderControl, style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
        )
    }
}

/// "把主密码印在应急包上"：勾选框与说明；还没有核对过的主密码时就地输入并核对；勾选后提醒风险。
struct KitPasswordChoice: View {
    @Environment(AppModel.self) private var model
    @Binding var include: Bool
    /// 就地输入时，输入框下说明为什么要再输入一次。
    let reentryHint: String
    @ViewState private var typed = ""
    @ViewState private var problem: String?
    @ViewState private var checking = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: KV.Space.s3) {
            VStack(alignment: .leading, spacing: KV.Space.s1) {
                Toggle(tr("把主密码印在应急包上"), isOn: $include)
                    .toggleStyle(.checkbox)
                    .font(KV.Typography.body)
                Text(tr("忘记主密码时，可以从应急包上找回。不勾选时留出空白，由你决定是否手写。"))
                    .font(KV.Typography.footnote)
                    .foregroundStyle(KV.Colors.fgSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, 22)
            }
            if include {
                if let verified = model.pendingKitPassword {
                    if !EmergencyKit.canPrint(verified) {
                        tooLong.padding(.leading, 22)
                    }
                } else {
                    reentry.padding(.leading, 22)
                }
                Banner(kind: .warning, message: tr("拿到这页纸和你的保险库数据，就能打开保险库。建议直接打印，不要保存 PDF。"))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onChange(of: include) { problem = nil }
    }

    private var tooLong: some View {
        Text(tr("主密码超过 {} 个字符，一页印不下。请不要勾选，自己手写在应急包上", "\(EmergencyKit.maxPrintedPasswordLength)"))
            .font(KV.Typography.caption)
            .foregroundStyle(KV.Colors.statusDangerFg)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// 刚才用 Touch ID 验证的（或中途锁定过）：输入主密码，在本机核对后才印上。
    private var reentry: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .lastTextBaseline, spacing: KV.Space.s2) {
                LabeledInput(label: tr("主密码"), focused: focused) {
                    SecureField("", text: $typed)
                        .focused($focused)
                        .onSubmit(check)
                }
                Button(tr("核对"), action: check)
                    .buttonStyle(.kvBordered)
                    .disabled(typed.isEmpty || checking)
                if checking { ProgressView().controlSize(.small) }
            }
            Text(problem ?? reentryHint)
                .font(KV.Typography.caption)
                .foregroundStyle(problem == nil ? KV.Colors.fgSecondary : KV.Colors.statusDangerFg)
                .fixedSize(horizontal: false, vertical: true)
        }
        .onAppear { focused = true }
    }

    private func check() {
        guard !typed.isEmpty, !checking else { return }
        checking = true
        let password = typed
        Task {
            problem = await model.verifyKitPassword(password)
            typed = ""
            checking = false
        }
    }
}

/// 保存 PDF 与打印。勾选了印上主密码但还没有核对通过时不可用。
struct KitActions: View {
    @Environment(AppModel.self) private var model
    let secretKey: SecretValue
    let accountId: String
    var password: KitPassword = .blank

    var body: some View {
        HStack(spacing: 8) {
            Button { save() } label: { Label(tr("保存 PDF…"), systemImage: "arrow.down.doc") }
                .buttonStyle(KVButtonStyle(kind: .secondary, fullWidth: true))
            Button { print() } label: { Label(tr("打印…"), systemImage: "printer") }
                .buttonStyle(KVButtonStyle(kind: .secondary, fullWidth: true))
        }
        .disabled(!password.canOutput)
    }

    private var pdf: Data {
        EmergencyKit.pdf(secretKey: secretKey.expose(), accountId: accountId, created: Date(), masterPassword: password.printed)
    }

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = tr("Keevo 应急包.pdf")
        panel.allowedContentTypes = [.pdf]
        panel.message = tr("打印或存到 U 盘后，请删除电脑上的这份 PDF")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try pdf.write(to: url, options: [.atomic, .completeFileProtection])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            model.showToast(tr("已保存应急包"))
        } catch {
            model.errorMessage = tr("无法保存：{}", "\(error.localizedDescription)")
        }
    }

    private func print() {
        guard let doc = PDFDocument(data: pdf) else { return }
        let info = NSPrintInfo.shared.copy() as? NSPrintInfo ?? NSPrintInfo.shared
        info.jobDisposition = .spool
        guard let op = doc.printOperation(for: info, scalingMode: .pageScaleToFit, autoRotate: true) else { return }
        op.jobTitle = tr("Keevo 应急包")
        op.run()
    }
}

// MARK: - ③ Touch ID

private struct TouchIDStep: View {
    @Environment(AppModel.self) private var model
    @Binding var password: String
    /// 拿不到上一步设置的主密码（中途锁定、退出后重开）：就地再输入一次（设计稿"Alpha 安装后的问题"）。在出现时
    /// 判断一次，输入时输入框不会消失。
    @ViewState private var askPassword = false
    @FocusState private var focused: Bool

    var body: some View {
        HeroIcon(systemImage: "touchid")
        Headline(title: tr("用 Touch ID 解锁"), subtitle: tr("平时用指纹解锁，不必每次输入主密码。"))
        VStack(alignment: .leading, spacing: 8) {
            Text(tr("以下情况仍需输入主密码：")).font(KV.Typography.footnote.weight(.semibold))
            Group {
                Text(tr("· Mac 重启后的第一次解锁"))
                Text(tr("· 超过 {} 天没有输入过主密码", "\(model.passwordIntervalDays)"))
                Text(tr("· 指纹有变化，或连续 3 次未能识别"))
            }
            .font(KV.Typography.footnote)
            .foregroundStyle(KV.Colors.fgSecondary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KV.Colors.bgSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        if askPassword {
            LabeledInput(label: tr("主密码"), hint: tr("开启 Touch ID 需要再输入一次主密码"), focused: focused) {
                SecureField("", text: $password)
                    .focused($focused)
                    .onSubmit { if !password.isEmpty { enable() } }
            }
        }
        VStack(spacing: 8) {
            Button { enable() } label: { Label(tr("开启 Touch ID"), systemImage: "touchid") }
                .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
                .keyboardShortcut(.defaultAction)
                .disabled(model.busy || password.isEmpty)
            Button(tr("以后再说")) { model.goToOnboarding(.browser) }
                .buttonStyle(KVButtonStyle(kind: .secondary, fullWidth: true))
        }
        .onAppear {
            askPassword = password.isEmpty
            if askPassword { focused = true }
        }
        Text(tr("以后也可以在「设置 → 安全」中开启。")).font(KV.Typography.footnote).foregroundStyle(KV.Colors.fgSecondary)
        ErrorText()
    }

    private func enable() {
        let pw = password
        Task {
            if await model.enableTouchID(password: pw) {
                password = ""
                model.goToOnboarding(.browser)
            }
        }
    }
}

// MARK: - ④ 连接浏览器

private struct BrowserStep: View {
    @Environment(AppModel.self) private var model
    @ViewState private var message: String?
    /// 点了"安装扩展"：展开安装步骤（扩展没有上架 Chrome 应用商店，设计稿"Alpha 安装后的问题"）。
    @ViewState private var showingSteps = false

    private struct Browser: Identifiable {
        let id: String
        let name: String
        let supported: Bool
    }

    private static let candidates = [
        Browser(id: "com.google.Chrome", name: "Google Chrome", supported: true),
        Browser(id: "com.microsoft.edgemac", name: "Microsoft Edge", supported: false),
        Browser(id: "com.brave.Browser", name: "Brave", supported: false),
    ]

    private var installed: [Browser] {
        Self.candidates.filter { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0.id) != nil }
    }

    var body: some View {
        HeroIcon(systemImage: "puzzlepiece.extension")
        Headline(title: tr("连接浏览器"), subtitle: tr("在网页上一键填充与保存登录"))
        if installed.isEmpty {
            Banner(kind: .info, message: tr("没有找到 Chrome。安装后可以在「设置 → 浏览器」中连接"))
        } else {
            KVCard {
                ForEach(Array(installed.enumerated()), id: \.element.id) { index, b in
                    if index > 0 { CardRowDivider() }
                    row(b)
                }
            }
        }
        if let message { Banner(kind: .warning, message: message) }
        if !showingSteps {
            Text(tr("装好后核对 6 个词完成配对"))
                .font(KV.Typography.footnote)
                .foregroundStyle(KV.Colors.fgSecondary)
        }
        VStack(spacing: 8) {
            Button(tr("继续")) { model.goToOnboarding(.done) }
                .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
                .keyboardShortcut(.defaultAction)
            Button(tr("跳过")) { model.goToOnboarding(.done) }.buttonStyle(.kvLink)
        }
        // 扩展装好后会自动发起配对：每两秒刷新一次连接状态
        .task {
            while !Task.isCancelled {
                model.refreshBrowserPairings()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder
    private func row(_ b: Browser) -> some View {
        let connected = model.browserPairings.contains { $0.browser == b.id }
        let state = !b.supported ? tr("稍后支持") : (connected ? tr("扩展已配对") : tr("扩展未配对"))
        HStack(spacing: 10) {
            Image(systemName: "globe").font(.system(size: 16)).foregroundStyle(KV.Colors.fgSecondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(b.name).font(KV.Typography.bodyStrong)
                Text(state).font(KV.Typography.footnote).foregroundStyle(connected ? KV.Colors.statusSuccessFg : KV.Colors.fgSecondary)
            }
            Spacer()
            if b.supported, !connected, !showingSteps {
                Button(tr("安装扩展")) { install() }.buttonStyle(.kvBordered)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        // 配对之后收起
        if b.supported, showingSteps, !connected {
            CardRowDivider()
            VStack(alignment: .leading, spacing: 12) {
                Text(tr("Alpha 版的扩展还没有上架 Chrome 应用商店，按下面三步安装："))
                    .font(KV.Typography.footnote)
                    .foregroundStyle(KV.Colors.fgSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                ChromeExtensionSteps()
                HStack(spacing: KV.Space.s2) {
                    ProgressView().controlSize(.mini)
                    Text(tr("正在等待扩展连接…"))
                }
                .font(KV.Typography.footnote)
                .foregroundStyle(KV.Colors.fgSecondary)
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// 登记本机通道，并展开安装步骤（不再打开 Chrome 应用商店：扩展没有上架）。
    private func install() {
        do {
            try NativeHostManifest.install()
        } catch {
            message = tr("这个构建无法连接浏览器（需要打包后的 Keevo.app）。可以稍后在「设置 → 浏览器」中连接。")
        }
        showingSteps = true
    }
}

// MARK: - ⑤ 完成

private struct DoneStep: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HeroIcon(systemImage: "checkmark", tint: KV.Colors.fgOnAccent, background: KV.Colors.statusSuccessFg)
        Headline(title: tr("一切就绪"), subtitle: tr("保险库已经准备好。接下来可以："))
        KVCard {
            next("square.and.arrow.down", tr("导入其他密码管理器的数据"), tr("1Password、Bitwarden、浏览器导出的文件"), .importData)
            CardRowDivider()
            next("puzzlepiece.extension", tr("在浏览器中使用"), tr("填充、保存与生成密码"), .browser)
            CardRowDivider()
            next("terminal", tr("设置 SSH Agent"), tr("让 ssh 与 git 使用保险库中的密钥"), .sshAgent)
        }
        Button(tr("开始使用")) { model.finishOnboarding(then: model.importAfterOnboarding ? .importData : nil) }
            .buttonStyle(KVButtonStyle(kind: .primary, fullWidth: true))
            .keyboardShortcut(.defaultAction)
    }

    private func next(_ symbol: String, _ title: String, _ detail: String, _ action: MainRequestAfterOnboarding) -> some View {
        Button { model.finishOnboarding(then: action) } label: {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .font(.system(size: 15))
                    .foregroundStyle(KV.Colors.accentFg)
                    .frame(width: 32, height: 32)
                    .background(KV.Colors.accentSubtle, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(KV.Typography.bodyStrong).foregroundStyle(KV.Colors.fgPrimary)
                    Text(detail).font(KV.Typography.footnote).foregroundStyle(KV.Colors.fgSecondary)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)).foregroundStyle(KV.Colors.fgTertiary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - 应急包 PDF

enum EmergencyKit {
    /// 账户密钥的二维码（纠错等级 M）。内容只有账户密钥本身。
    static func qrImage(_ text: String, scale: CGFloat = 8) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) else { return nil }
        let rep = NSCIImageRep(ciImage: output)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }

    /// 印在应急包上的主密码最多多少个字符（规范化之后）：再长一页 A4 就放不下。
    static let maxPrintedPasswordLength = 200

    /// 主密码印出的形式：与解锁时一样做 NFKD 规范化（spec/crypto.md §6），照着输入就能解锁
    /// （例如全角空格印成普通空格）。
    static func printedForm(_ password: String) -> String {
        password.decomposedStringWithCompatibilityMapping
    }

    static func canPrint(_ password: String) -> Bool {
        printedForm(password).count <= maxPrintedPasswordLength
    }

    /// 逐字印出主密码：空格印成 `mark` 色的 ␣，其他看不见的字符印成 `mark` 色的 ⟨U+XXXX⟩。
    static func passwordText(_ password: String, mark: Color) -> Text {
        printedForm(password).reduce(Text(verbatim: "")) { partial, c in
            if c == " " {
                return partial + Text(verbatim: "␣").foregroundColor(mark)
            }
            if c.unicodeScalars.allSatisfy(isInvisible) {
                let codes = c.unicodeScalars.map { String(format: "U+%04X", $0.value) }.joined(separator: " ")
                return partial + Text(verbatim: "⟨\(codes)⟩").foregroundColor(mark)
            }
            return partial + Text(verbatim: String(c))
        }
    }

    private static func isInvisible(_ s: Unicode.Scalar) -> Bool {
        s.properties.isWhitespace || s.properties.isDefaultIgnorableCodePoint
            || [.control, .format, .lineSeparator, .paragraphSeparator].contains(s.properties.generalCategory)
    }

    /// A4 一页的 PDF。只在内存中生成，由用户选择保存或打印。`masterPassword` 不为 nil 时印出主密码，
    /// 否则留出书写处。
    @MainActor
    static func pdf(secretKey: String, accountId: String, created: Date, masterPassword: String? = nil) -> Data {
        let size = CGSize(width: 595, height: 842)
        let page = KitPage(secretKey: secretKey, accountId: accountId, created: created, masterPassword: masterPassword)
            .frame(width: size.width, height: size.height)
            .environment(\.colorScheme, .light)
        let renderer = ImageRenderer(content: page)
        let data = NSMutableData()
        renderer.render { _, render in
            var box = CGRect(origin: .zero, size: size)
            guard let consumer = CGDataConsumer(data: data as CFMutableData),
                  let ctx = CGContext(consumer: consumer, mediaBox: &box, [
                      kCGPDFContextTitle as String: tr("Keevo 应急包"),
                      kCGPDFContextCreator as String: "Keevo",
                  ] as CFDictionary)
            else { return }
            ctx.beginPDFPage(nil)
            render(ctx)
            ctx.endPDFPage()
            ctx.closePDF()
        }
        return data as Data
    }
}

/// 应急包的一页（打印用：白底黑字，不随深色模式变化）。
private struct KitPage: View {
    let secretKey: String
    let accountId: String
    let created: Date
    /// 印出的主密码；nil 时留出书写处。
    var masterPassword: String?

    private let ink = Color.black
    private let gray = Color(white: 0.4)
    private let line = Color(white: 0.75)

    var body: some View {
        VStack(alignment: .leading, spacing: 22) {
            HStack(alignment: .firstTextBaseline) {
                Text(tr("Keevo 应急包")).font(.system(size: 26, weight: .bold))
                if UILanguage.current == .zh {
                    Text("Emergency Kit").font(.system(size: 14)).foregroundStyle(gray)
                }
                Spacer()
                Text(tr("创建于 {}", "\(created.formatted(.dateTime.year().month().day()))")).font(.system(size: 11)).foregroundStyle(gray)
            }
            Text(masterPassword == nil
                ? tr("在新设备上登录、或从备份恢复时，需要下面的账户密钥和你的主密码。打印出来，和主密码分开存放在安全的地方。Keevo 不保存它们，丢失后没有人能帮你恢复数据。")
                : tr("在新设备上登录、或从备份恢复时，需要下面的账户密钥和主密码。打印出来，存放在只有你能拿到的地方。Keevo 不保存它们，丢失后没有人能帮你恢复数据。"))
                .font(.system(size: 12))
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 16) {
                // 账户密钥独占一行，绝不截断
                field(tr("账户密钥（Secret Key）")) {
                    Text(secretKey)
                        .font(.system(size: 18, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                        .fixedSize()
                }
                HStack(alignment: .bottom, spacing: 20) {
                    VStack(alignment: .leading, spacing: 14) {
                        field(tr("账户 ID")) {
                            Text(accountId).font(.system(size: 10, design: .monospaced)).foregroundStyle(gray).fixedSize()
                        }
                        Text(tr("账户密钥中没有字母 I、L、O、U：看起来像 0 或 1 的字符都是数字。"))
                            .font(.system(size: 10))
                            .foregroundStyle(gray)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                    if let qr = EmergencyKit.qrImage(secretKey, scale: 10) {
                        VStack(spacing: 4) {
                            Image(nsImage: qr).interpolation(.none).resizable().frame(width: 110, height: 110)
                            Text(tr("扫描以输入账户密钥")).font(.system(size: 9)).foregroundStyle(gray)
                        }
                    }
                }
            }
            .padding(18)
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(ink, lineWidth: 1.5))
            if let masterPassword {
                printedPassword(masterPassword)
                Text(tr("这页纸上同时有账户密钥和主密码：拿到它和你的保险库数据，就能打开保险库。请把它当作保险库本身来保管。"))
                    .font(.system(size: 11, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                field(tr("主密码（可选，自己决定是否写在这里）")) {
                    VStack(spacing: 26) {
                        Rectangle().fill(line).frame(height: 1)
                        Rectangle().fill(line).frame(height: 1)
                    }
                    .padding(.top, 22)
                }
                Text(tr("如果把主密码写在这页纸上，请把它当作保险库本身来保管。"))
                    .font(.system(size: 10))
                    .foregroundStyle(gray)
            }
            VStack(alignment: .leading, spacing: 8) {
                Text(tr("怎样保管")).font(.system(size: 13, weight: .semibold))
                ForEach(Array(keepingTips.enumerated()), id: \.offset) { i, s in
                    Text("\(i + 1). \(s)").font(.system(size: 11))
                }
            }
            Spacer()
            Text(tr("Keevo · 开源、只在你的设备上的密码管理器")).font(.system(size: 9)).foregroundStyle(gray)
        }
        .foregroundStyle(ink)
        .padding(48)
        .background(Color.white)
    }

    private var keepingTips: [String] {
        masterPassword == nil
            ? [tr("打印出来，或抄写账户密钥。"), tr("和主密码分开存放在安全的地方，例如家里的抽屉。"), tr("不要存进其他云端笔记或截图；保存的 PDF 打印后请删除。")]
            : [tr("打印出来，不要截图或存进云端笔记。"), tr("存放在只有你能拿到的地方，例如上锁的抽屉。"), tr("保存过的 PDF，打印后请删除。")]
    }

    /// 印出的主密码：单独一个框，等宽字体，太长时换行、不截断；越长字越小，保证一页放得下。
    private func printedPassword(_ password: String) -> some View {
        let length = EmergencyKit.printedForm(password).count
        let size: CGFloat = length <= 46 ? 16 : (length <= 120 ? 13 : 11)
        let hasSpace = EmergencyKit.printedForm(password).contains(" ")
        return VStack(alignment: .leading, spacing: 8) {
            Text(tr("主密码")).font(.system(size: 10, weight: .semibold)).foregroundStyle(gray)
            EmergencyKit.passwordText(password, mark: Color(white: 0.55))
                .font(.system(size: size, weight: .semibold, design: .monospaced))
                .lineSpacing(size * 0.3)
                .fixedSize(horizontal: false, vertical: true)
            Text(hasSpace ? tr("区分大小写；␣ 表示一个空格。") : tr("区分大小写。"))
                .font(.system(size: 10))
                .foregroundStyle(gray)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(ink, lineWidth: 1.5))
    }

    private func field(_ label: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.system(size: 10, weight: .semibold)).foregroundStyle(gray)
            content()
        }
    }
}

// MARK: - 重新保存应急包（设置 → 安全）

extension AppModel {
    var accountId: String { (try? vault?.accountId()) ?? "" }

    /// 验证身份后取出账户密钥（重新保存应急包）。用主密码验证时记下它，用户选择印上主密码时不必再输入；
    /// 用 Touch ID 验证时没有主密码，印上之前要就地输入并核对。
    func revealEmergencyKit(password: String?) async -> Bool {
        guard let vault else { return false }
        do {
            pendingSecretKey = try await Task.detached { try vault.emergencyKitSecretKey(password: password) }.value
            pendingKitPassword = password
            errorMessage = nil
            return true
        } catch KeevoError.Cancelled {
            return false
        } catch {
            errorMessage = Self.describe(error)
            return false
        }
    }

    /// 核对要印在应急包上的主密码（只在本机核对）。通过时记下它并返回 nil，否则返回说明。
    func verifyKitPassword(_ password: String) async -> String? {
        guard let vault else { return Self.describe(KeevoError.Locked) }
        guard EmergencyKit.canPrint(password) else {
            return tr("主密码超过 {} 个字符，一页印不下。请不要勾选，自己手写在应急包上", "\(EmergencyKit.maxPrintedPasswordLength)")
        }
        do {
            try await Task.detached { try vault.reverify(password: password) }.value
        } catch KeevoError.WrongCredentials {
            return tr("主密码不正确。")
        } catch {
            if case KeevoError.Locked = error { lock() }
            return Self.describe(error)
        }
        pendingKitPassword = password
        return nil
    }
}

/// 设置中重新保存应急包（设计稿"Keevo 应急包：填入主密码"）。
struct EmergencyKitSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// 把主密码印在应急包上：默认不勾选，也不记住上次的选择。
    @ViewState private var includePassword: Bool

    init(includePassword: Bool = false) {
        _includePassword = ViewState(initialValue: includePassword)
    }

    var body: some View {
        let password = KitPassword(include: includePassword, verified: model.pendingKitPassword)
        SheetScaffold(
            focusContainer: true,
            title: tr("应急包"),
            subtitle: tr("在新设备上登录或从备份恢复时需要它"),
            systemImage: "lifepreserver",
            width: 500
        ) {
            VStack(alignment: .leading, spacing: KV.Space.s3) {
                if let key = model.pendingSecretKey {
                    KitPreview(secretKey: key.expose(), password: password)
                    KitPasswordChoice(include: $includePassword, reentryHint: tr("刚才是用 Touch ID 验证的，印上主密码前要再输入一次"))
                    KitActions(secretKey: key, accountId: model.accountId, password: password)
                }
                // 勾选后改由上方的风险提示说明
                if !includePassword {
                    Text(tr("打印或存到 U 盘后，请删除电脑上的这份 PDF"))
                        .font(KV.Typography.footnote)
                        .foregroundStyle(KV.Colors.fgSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } footer: {
            Button(tr("完成")) { dismiss() }
                .buttonStyle(.kvPrimary)
                .keyboardShortcut(.defaultAction)
        }
        .onDisappear {
            model.pendingSecretKey = nil
            model.pendingKitPassword = nil
        }
    }
}

// MARK: - 主密码练习

/// 练习的时间表：账户创建后第 3 天、第 7 天，之后每 30 天一次。只在开启了 Touch ID 时提醒。
enum PracticeSchedule {
    private static let startKey = "practice.start"
    private static let countKey = "practice.count"
    private static let lastKey = "practice.last"
    static let offKey = "practice.off"
    private static let day: TimeInterval = 86_400

    /// 开始计时（完成首次使用时；老用户第一次运行到这里时）。
    static func start(now: Date = Date()) {
        let d = UserDefaults.standard
        if d.object(forKey: startKey) == nil { d.set(now, forKey: startKey) }
    }

    static var enabled: Bool {
        get { !UserDefaults.standard.bool(forKey: offKey) }
        set { UserDefaults.standard.set(!newValue, forKey: offKey) }
    }

    static func nextDue() -> Date? {
        let d = UserDefaults.standard
        guard let start = d.object(forKey: startKey) as? Date else { return nil }
        switch d.integer(forKey: countKey) {
        case 0: return start.addingTimeInterval(3 * day)
        case 1: return start.addingTimeInterval(7 * day)
        default: return ((d.object(forKey: lastKey) as? Date) ?? start).addingTimeInterval(30 * day)
        }
    }

    static func due(now: Date = Date()) -> Bool {
        enabled && (nextDue().map { now >= $0 } ?? false)
    }

    /// 练习过或跳过：进入下一次。
    static func record(now: Date = Date()) {
        let d = UserDefaults.standard
        d.set(d.integer(forKey: countKey) + 1, forKey: countKey)
        d.set(now, forKey: lastKey)
    }
}

extension AppModel {
    /// 解锁之后：到了练习的时间、并且平时用 Touch ID 解锁时，提醒练习一次主密码。
    func schedulePracticeReminder() {
        guard isBackground else { return }
        PracticeSchedule.start()
        guard touchIDEnabled, PracticeSchedule.due(), onboardingStep == nil else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.5))
            if phase == .unlocked { showingPractice = true }
        }
    }

    /// 核对主密码（只在本机核对）。
    func practice(password: String) async -> Bool {
        guard let vault else { return false }
        do {
            try await Task.detached { try vault.reverify(password: password) }.value
            errorMessage = nil
            PracticeSchedule.record()
            showToast(tr("主密码正确"))
            return true
        } catch KeevoError.WrongCredentials {
            errorMessage = tr("主密码不正确。想不起来时请用应急包，并尽快修改主密码")
            return false
        } catch {
            errorMessage = Self.describe(error)
            return false
        }
    }
}

struct PracticeSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @FocusState private var passwordFocused: Bool
    @ViewState private var password = ""
    @ViewState private var working = false

    var body: some View {
        SheetScaffold(
            title: tr("练习一次主密码"),
            subtitle: tr("输入一次主密码，确认你还记得它"),
            systemImage: "key",
            width: 460
        ) {
            VStack(alignment: .leading, spacing: KV.Space.s3) {
                LabeledInput(label: tr("主密码"), focused: passwordFocused) {
                    SecureField("", text: $password)
                        .focused($passwordFocused)
                        .onSubmit(check)
                        .onAppear { passwordFocused = true }
                }
                Text(tr("只在这台 Mac 上核对，不会保存"))
                    .font(KV.Typography.footnote)
                    .foregroundStyle(KV.Colors.fgSecondary)
                ErrorText()
                Button(tr("不再提醒")) {
                    PracticeSchedule.enabled = false
                    dismiss()
                }
                .buttonStyle(.kvLink)
            }
        } footer: {
            Button(tr("跳过")) {
                PracticeSchedule.record()
                dismiss()
            }
            .buttonStyle(.kvSecondary)
            .keyboardShortcut(.cancelAction)
            if working { ProgressView().controlSize(.small) }
            Button(tr("核对"), action: check)
                .buttonStyle(.kvPrimary)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || working)
        }
        .onDisappear { model.errorMessage = nil }
    }

    private func check() {
        guard !password.isEmpty, !working else { return }
        working = true
        Task {
            if await model.practice(password: password) { dismiss() }
            password = ""
            working = false
        }
    }
}
