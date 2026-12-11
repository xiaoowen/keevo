// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 界面截图（只在 debug 构建中编译）：在临时目录新建账户并填入示例数据，把各个页面离屏渲染为 PNG，
// 浅色与深色各一张，用于对照设计稿检查界面。不显示任何窗口，不读写用户的数据。
// 入口：`keevo-snapshots`（scripts/snapshots.sh）。

#if DEBUG
import AppKit
import CryptoKit
import KeevoKit
import SwiftUI

/// 只用于截图的软件"Secure Enclave"：密钥以原始字节作为 blob，没有任何保护。
private final class SnapshotEnclave: SecureEnclaveProvider, @unchecked Sendable {
    func createKey(purpose: UInt8) throws -> EnclaveKeyData {
        let key = P256.KeyAgreement.PrivateKey()
        return EnclaveKeyData(blob: key.rawRepresentation, publicKey: key.publicKey.x963Representation)
    }

    func agreeEphemeral(publicKey: Data) throws -> EphemeralAgreementData {
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: publicKey)
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try eph.sharedSecretFromKeyAgreement(with: peer)
        return EphemeralAgreementData(ephemeralPublic: eph.publicKey.x963Representation, shared: shared.withUnsafeBytes { Data($0) })
    }

    func agree(purpose: UInt8, keyBlob: Data, ephemeralPublic: Data) throws -> Data {
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublic)
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: keyBlob)
        return try key.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}

public enum Snapshots {
    /// 运行全部截图后退出。参数：输出目录（默认 `./snapshots`）；其余参数为只截的页面名称（包含匹配）。
    @MainActor
    public static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        Task { @MainActor in
            let code = await run()
            exit(code)
        }
        app.run()
    }

    @MainActor
    private static func run() async -> Int32 {
        let args = CommandLine.arguments
        let out = URL(fileURLWithPath: args.count > 1 ? args[1] : "snapshots", isDirectory: true)
        let filters = Array(args.dropFirst(2))
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent("keevo-snapshots-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: temp) }

        let model = AppModel(dataDirectory: temp, enclave: SnapshotEnclave(), background: false)
        var shooter = Shooter(out: out, model: model, filters: filters)

        let onboarding = CGSize(width: 1000, height: 720)
        await shooter.shoot("onboarding", size: onboarding) { RootView() }
        model.onboardingStep = .password
        await shooter.shoot("onboarding-password", size: onboarding) { RootView() }
        await model.createAccount(password: "截图用的主密码 correct horse")
        guard let vault = model.vault, let secretKey = model.pendingSecretKey else {
            print("✗ 创建账户失败：\(model.errorMessage ?? "未知错误")")
            return 1
        }
        for step in [OnboardingStep.kit, .touchID, .browser, .done] {
            model.onboardingStep = step
            await shooter.shoot("onboarding-\(step.rawValue)", size: onboarding) { RootView() }
        }
        // 应急包上印出主密码（设计稿"Keevo 应急包：填入主密码"）：新建账户时设置的主密码已经核对过
        await shooter.shoot("onboarding-kit-password", size: onboarding) {
            ScrollView {
                VStack(spacing: 20) { KitStep(includePassword: true) }
                    .frame(width: 400)
                    .padding(.top, 52)
                    .padding(.bottom, 32)
                    .frame(maxWidth: .infinity)
            }
            .background(KV.Colors.bgCanvas)
        }
        model.onboardingStep = nil
        // 应急包 PDF：写到输出目录，便于检查。印上主密码的两份：带空格的口令短语；最长能印的主密码
        if shooter.wants("emergency-kit") {
            let kits: [(String, String?)] = [
                ("emergency-kit", nil),
                ("emergency-kit-password", "Lantern orbit 7 quiver　全角空格"),
                ("emergency-kit-password-longest", String(repeating: "Wq8#kd2-", count: 25)),
            ]
            for (name, password) in kits {
                let pdf = EmergencyKit.pdf(secretKey: secretKey.expose(), accountId: model.accountId, created: Date(), masterPassword: password)
                try? pdf.write(to: out.appendingPathComponent("\(name).pdf"))
            }
        }
        // 面板关闭时会清除账户密钥与主密码，每张（浅色、深色）截图之前重新放入。
        // 刚用主密码验证过：直接印上；刚用 Touch ID 验证过：就地输入主密码并核对
        let kitPassword = model.pendingKitPassword
        for (name, include, password) in [
            ("emergency-kit-sheet", false, kitPassword),
            ("emergency-kit-sheet-password", true, kitPassword),
            ("emergency-kit-sheet-touchid", true, nil),
        ] {
            await shooter.shoot(name, sheet: true, prepare: {
                model.pendingSecretKey = secretKey
                model.pendingKitPassword = password
            }) { EmergencyKitSheet(includePassword: include) }
        }
        model.pendingSecretKey = nil
        model.pendingKitPassword = nil

        let ids: SampleItems
        do {
            ids = try SampleData.populate(vault)
        } catch {
            print("✗ 示例数据：\(error)")
            return 1
        }
        // 附件：证书与架构图（内容是虚构的）
        let files = temp.appendingPathComponent("attachments", isDirectory: true)
        try? FileManager.default.createDirectory(at: files, withIntermediateDirectories: true)
        let pem = files.appendingPathComponent("ca-certificate.pem")
        let png = files.appendingPathComponent("架构图.png")
        try? Data(String(repeating: "-----BEGIN CERTIFICATE-----\nMIIB…\n", count: 60).utf8).write(to: pem)
        try? Data(repeating: 7, count: 248 * 1024).write(to: png)
        _ = await model.addAttachments(itemId: ids.database, urls: [pem, png])
        model.reloadAfterBrowserWrite()

        // 条目详情的"最近授权"：示例记录（真实记录来自命令行服务与 SSH Agent）
        model.recentItemUse[ids.environment] = ItemUseRecord(
            date: Date().addingTimeInterval(-180),
            origin: RequestOrigin(
                app: "iTerm", command: "keevo run --env-file .env.keevo -- npm run dev", parentName: "zsh",
                parentCommand: nil, inTerminal: true
            )
        )
        let main = CGSize(width: 1200, height: 760)
        await shooter.shoot("main-login", size: main) { MainView(initialItem: ids.login) }
        await shooter.shoot("main-ssh", size: main) { MainView(initialSidebar: .type("ssh_key"), initialItem: ids.ssh) }
        await shooter.shoot("main-api", size: main) { MainView(initialItem: ids.api) }
        await shooter.shoot("main-database", size: main) { MainView(initialItem: ids.database) }
        await shooter.shoot("main-environment", size: main) { MainView(initialItem: ids.environment) }
        await shooter.shoot("main-note", size: main) { MainView(initialItem: ids.note) }
        await shooter.shoot("main-email", size: main) { MainView(initialItem: ids.email) }
        await shooter.shoot("main-two-factor", size: main) { MainView(initialItem: ids.twoFactor) }
        await shooter.shoot("main-no-selection", size: main) { MainView() }
        await shooter.shoot("main-empty-trash", size: main) { MainView(initialSidebar: .trash) }
        await model.runSecurityCheck()
        await shooter.shoot("security-center", size: main) { MainView(initialSidebar: .security) }
        await shooter.shoot("breach-confirm", sheet: true) { BreachCheckConfirmSheet {} }
        await shooter.shoot("main-weak", size: main) { MainView(initialItem: ids.weak) }

        await shooter.shoot("editor-login", size: main) { MainView(initialItem: ids.login, initialEditing: true) }
        await shooter.shoot("editor-environment", size: main) { MainView(initialItem: ids.environment, initialEditing: true) }
        await shooter.shoot("history", sheet: true) { HistorySheet(itemId: ids.login) }
        await shooter.shoot("generator", sheet: true) { GeneratorView() }
        if let choice = NewItemChoice.all.first {
            await shooter.shoot("new-item", sheet: true) {
                NewItemSheet(choice: choice, defaultVault: model.vaults.first?.id) { _ in }
            }
        }
        await shooter.shoot("new-login", sheet: true) {
            NewLoginSheet(defaultVault: model.vaults.first?.id, chooseType: { _ in }) { _ in }
        }
        await shooter.shoot("dialog-reverify", sheet: true) {
            ReverifySheet(title: "解除「Chrome · 个人」的配对", message: "解除后，这个扩展立即断开，不能再取用任何密码。请先确认是你本人。", confirmTitle: "解除配对", destructive: true) { _ in false }
        }
        // 导入 SSH 私钥（设计稿"macOS · 导入 SSH 私钥"）：有口令保护、口令错误、不支持的算法
        let encryptedKey = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA9aYwopX
        …
        -----END OPENSSH PRIVATE KEY-----
        """
        let rsaKey = encryptedKey.replacingOccurrences(of: "AAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA9aYwopX", with: "AAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAACFwAAAAdzc2gtcnNh")
        await shooter.shoot("ssh-import-passphrase", sheet: true) {
            ImportSshKeySheet(itemId: ids.ssh, text: encryptedKey, passphrase: "correct horse", needsPassphrase: true)
        }
        await shooter.shoot("ssh-import-wrong", sheet: true) {
            ImportSshKeySheet(itemId: ids.ssh, text: encryptedKey, needsPassphrase: true, problem: (.danger, AppModel.sshKeyProblem(code: "wrong_passphrase")))
        }
        await shooter.shoot("ssh-import-unsupported", sheet: true) {
            ImportSshKeySheet(itemId: ids.ssh, text: rsaKey, needsPassphrase: false, problem: (.warning, AppModel.sshKeyProblem(code: "unsupported", detail: "ssh-dss")))
        }
        await shooter.shoot("kdf-confirm", sheet: true) {
            KdfConfirmSheet(info: KdfInfo(memoryKib: 4 * 1024 * 1024, iterations: 12, parallelism: 4)) {}
        }
        await shooter.shoot("settings-general", sheet: true) { SettingsView(initialPage: .general) }
        await shooter.shoot("settings-security", sheet: true) { SettingsView(initialPage: .security) }
        await shooter.shoot("quick-access", size: CGSize(width: 680, height: 420)) {
            QuickAccessPreview(model: model, query: "git").padding(20).frame(width: 680, height: 420, alignment: .top)
        }
        // 备份：三份不同原因的备份
        for kind in ["auto", "import", "manual"] { await model.backupNow(kind: kind) }
        await shooter.shoot("settings-backup", sheet: true) { SettingsView(initialPage: .backup) }
        await shooter.shoot("restore-picker", sheet: true) { RestorePickerSheet { _ in } }
        if let backup = model.backups.first(where: { $0.kind == "import" }) {
            let check = BackupCheck(createdMs: backup.createdMs, olderMasterPassword: false)
            await shooter.shoot("restore-confirm", sheet: true) { RestoreConfirmSheet(target: RestoreTarget(backup: backup, check: check)) }
            // 预审修复：备份之后改过主密码；文件名中的时间与备份内记录的不一致
            let rolledBack = BackupCheck(createdMs: backup.createdMs, olderMasterPassword: true)
            await shooter.shoot("restore-rollback", sheet: true) { RestoreConfirmSheet(target: RestoreTarget(backup: backup, check: rolledBack)) }
            let renamed = BackupCheck(createdMs: backup.createdMs - 16 * 86_400_000, olderMasterPassword: false)
            await shooter.shoot("restore-renamed", sheet: true) { RestoreConfirmSheet(target: RestoreTarget(backup: backup, check: renamed)) }
        }
        // 导入与导出
        let exportFile = URL(fileURLWithPath: "/Users/me/Downloads/bitwarden_export_20261119.json")
        let preview = ImportPreview(groups: [
            ImportGroup(itemType: "login", original: nil, count: 142),
            ImportGroup(itemType: "secure_note", original: nil, count: 12),
            ImportGroup(itemType: "ssh_key", original: nil, count: 1),
            ImportGroup(itemType: "secure_note", original: "credit_card", count: 3),
            ImportGroup(itemType: "secure_note", original: "identity", count: 1),
        ], total: 159, duplicates: 4, withAttachments: 2, attachments: 0)
        await shooter.shoot("import-source", sheet: true) { ImportSheet(file: exportFile) }
        await shooter.shoot("import-password", sheet: true) { ImportSheet(step: .password, file: exportFile) }
        await shooter.shoot("import-preview", sheet: true) { ImportSheet(step: .preview, file: exportFile, preview: preview) }
        await shooter.shoot("import-done", sheet: true) {
            ImportSheet(step: .done, file: exportFile, preview: preview,
                        result: ImportResult(itemIds: Array(repeating: "x", count: 159), skipped: 4, withAttachments: 2),
                        backup: model.backups.first)
        }
        await shooter.shoot("export", sheet: true) { ExportSheet() }
        await shooter.shoot("export-verify", sheet: true) { ExportConfirmSheet(kind: .encrypted) { _ in false } }
        await shooter.shoot("export-plain", sheet: true) { ExportConfirmSheet(kind: .plain(csv: true)) { _ in false } }
        await shooter.shoot("practice", sheet: true) { PracticeSheet() }
        // 品牌标志：应用内标志与菜单栏图标（已解锁 / 已锁定）
        await shooter.shoot("brand-mark", size: CGSize(width: 360, height: 140)) {
            HStack(spacing: 28) {
                BrandLogo(size: 72)
                BrandLogo(size: 22)
                ForEach([true, false], id: \.self) { unlocked in
                    Image(nsImage: BrandMark.menuBarImage(unlocked: unlocked))
                        .renderingMode(.template)
                        .foregroundStyle(KV.Colors.fgPrimary)
                        .scaleEffect(2)
                }
            }
            .frame(width: 360, height: 140)
            .background(KV.Colors.bgCanvas)
        }
        await shooter.shoot("attachment-delete", sheet: true) { DeleteAttachmentSheet(name: "架构图.png") {} }
        await shooter.shoot("attachment-too-big", sheet: true) {
            TooBigAttachmentSheet(file: TooBigAttachment(name: "数据库备份.sql", size: 1_288_490_189))
        }
        await shooter.shoot("attachment-drop", size: CGSize(width: 700, height: 300)) {
            AttachmentDropOverlay(title: "生产数据库").frame(width: 700, height: 300).background(KV.Colors.bgCanvas)
        }
        await shooter.shoot("settings-browser", sheet: true) { SettingsView(initialPage: .browser) }
        model.refreshDeveloper()
        await shooter.shoot("settings-developer", sheet: true) { SettingsView(initialPage: .developer) }

        let words = zip(["秋千", "珍珠", "薄荷", "稻米", "企鹅", "胡同"], ["swing", "pearl", "mint", "rice", "penguin", "alley"])
            .map { SasWord(zh: $0, en: $1) }
        let deadline = Date().addingTimeInterval(42)
        await shooter.shoot("dialog-pairing", sheet: true) {
            PairingConfirmSheet(request: PairingRequest(words: words, name: "Chrome · 个人", browser: "com.google.Chrome", deadline: deadline) { _ in })
        }
        let fill = BrowserFillRequest(pairingId: "", pairingName: "Chrome · 个人", browser: "com.google.Chrome", itemId: ids.login, title: "GitHub", username: "octocat", site: "https://github.com")
        await shooter.shoot("dialog-fill", sheet: true) {
            FillAuthorizationSheet(request: FillAuthorizationRequest(request: fill, deadline: deadline) { _ in })
        }
        let update = BrowserUpdateRequest(pairingId: "", pairingName: "Chrome · 个人", browser: "com.google.Chrome", itemId: ids.login, title: "GitHub", username: "octocat", site: "https://github.com")
        await shooter.shoot("dialog-update", sheet: true) {
            UpdateConfirmationSheet(request: UpdateConfirmationRequest(request: update, changed: true, deadline: deadline) { _ in })
        }

        let terminal = RequestOrigin(
            app: "iTerm", command: "keevo run --env-file .env.keevo -- npm run dev", parentName: "zsh",
            parentCommand: nil, inTerminal: true
        )
        await shooter.shoot("dialog-cli", sheet: true) {
            CliAuthorizationSheet(request: CliAuthorizationRequest(origin: terminal, deadline: deadline) { _ in })
        }
        let sshOrigin = RequestOrigin(
            app: "iTerm", command: "ssh git@github.com git-receive-pack me/keevo.git",
            parentName: "git", parentCommand: "git push", inTerminal: true
        )
        let sign = SshSignRequest(
            origin: sshOrigin, itemId: ids.ssh, keyTitle: "GitHub SSH 密钥",
            fingerprint: "SHA256:7c8GBuOAt2qcDj3Pik3RNArB+fLS3hcl/jaWXEu0Xq0",
            hostFingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", hostVerified: true,
            forwarded: false, policy: "session"
        )
        await shooter.shoot("dialog-ssh", sheet: true) {
            SshSignSheet(request: SshAuthorizationRequest(request: sign, deadline: deadline) { _ in })
        }
        var forwardedSign = sign
        forwardedSign.forwarded = true
        await shooter.shoot("dialog-ssh-forwarded", sheet: true) {
            SshSignSheet(request: SshAuthorizationRequest(request: forwardedSign, deadline: deadline) { _ in })
        }

        model.lock()
        model.unlockWaiter = .cli
        await shooter.shoot("lock-waiting", size: CGSize(width: 960, height: 640)) { RootView() }
        model.unlockWaiter = nil
        await shooter.shoot("lock", size: CGSize(width: 960, height: 640)) { RootView() }
        // 用错误的主密码解锁一次：输入框下说明"主密码不正确"
        if shooter.wants("lock-wrong") {
            await model.unlock(password: "不是这个密码", secretKey: "")
            await shooter.shoot("lock-wrong", size: CGSize(width: 960, height: 640)) { RootView() }
            model.wrongCredentials = false
        }
        await shooter.shoot("enclave-unavailable", size: CGSize(width: 960, height: 640)) { EnclaveUnavailableView() }
        print("截图完成：\(shooter.count) 张，保存在 \(out.path)")
        return 0
    }
}

@MainActor
private struct Shooter {
    let out: URL
    let model: AppModel
    let filters: [String]
    var count = 0

    /// 浅色与深色各渲染一张：`<名称>-light.png`、`<名称>-dark.png`。
    /// `size` 为 `nil` 时按内容的自然大小截取；`sheet` 为真时不带窗口外框（面板、设置）。
    func wants(_ name: String) -> Bool {
        filters.isEmpty || filters.contains(where: { name.contains($0) })
    }

    /// `prepare` 在每一张之前运行：上一张关闭时视图可能清除了模型中的状态。
    mutating func shoot<V: View>(
        _ name: String, size: CGSize? = nil, sheet: Bool = false, prepare: () -> Void = {}, @ViewBuilder _ view: () -> V
    ) async {
        guard wants(name) else { return }
        for dark in [false, true] {
            prepare()
            let base = view().tinted.environment(model)
            let host: NSHostingView<AnyView>
            if let size {
                host = NSHostingView(rootView: AnyView(base.frame(width: size.width, height: size.height)))
                host.frame = CGRect(origin: .zero, size: size)
            } else {
                host = NSHostingView(rootView: AnyView(base.fixedSize().background(KV.Colors.bgRaised)))
                host.frame = CGRect(origin: .zero, size: host.fittingSize)
            }
            let window = NSWindow(
                contentRect: host.frame,
                styleMask: sheet ? [.borderless] : [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            // 由 ARC 管理；默认关闭时自行释放，会与 ARC 重复释放
            window.isReleasedWhenClosed = false
            // 与应用的窗口一致：隐藏标题栏（KeevoApp 的 .hiddenTitleBar）
            window.titlebarAppearsTransparent = true
            window.titleVisibility = .hidden
            window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            window.contentView = host
            window.layoutIfNeeded()
            // 让 SwiftUI 完成首次布局与 onAppear / task 中的加载
            for _ in 0..<6 {
                try? await Task.sleep(for: .milliseconds(80))
                host.layoutSubtreeIfNeeded()
            }
            if size == nil {
                // 加载之后内容可能变高
                window.setContentSize(host.fittingSize)
                host.layoutSubtreeIfNeeded()
            }
            // 连同标题栏与工具栏一起截（窗口的框架视图）；面板只截内容
            let frameView = sheet ? host : (window.contentView?.superview ?? host)
            guard let rep = frameView.bitmapImageRepForCachingDisplay(in: frameView.bounds) else { continue }
            frameView.cacheDisplay(in: frameView.bounds, to: rep)
            let file = out.appendingPathComponent("\(name)-\(dark ? "dark" : "light").png")
            try? rep.representation(using: .png, properties: [:])?.write(to: file)
            window.contentView = nil
            window.close()
            count += 1
        }
    }
}

struct SampleItems {
    var login = ""
    var ssh = ""
    var api = ""
    var database = ""
    var environment = ""
    var note = ""
    var email = ""
    var twoFactor = ""
    /// 安全中心的示例：弱密码、与其他条目重复、http 网址。
    var weak = ""
}

/// 截图用的示例数据：覆盖每种条目类型。值都是虚构的。
enum SampleData {
    static func populate(_ vault: KeevoVault) throws -> SampleItems {
        let vaultId = try vault.vaults()[0].id
        var ids = SampleItems()

        func make(_ type: String, _ title: String, preset: String? = nil, values: [String: String], tags: [String] = [], favorite: Bool = false) throws -> String {
            let id = try vault.createItem(vaultId: vaultId, itemType: type, preset: preset, title: title)
            let detail = try vault.item(itemId: id)
            var edits: [ItemEdit] = detail.fields.compactMap { f in
                values[f.label].map { ItemEdit.setFieldValue(fieldId: f.id, value: $0) }
            }
            edits += tags.map { ItemEdit.addTag(tag: $0) }
            if favorite { edits.append(.setFavorite(favorite: true)) }
            if !edits.isEmpty { try vault.updateItem(itemId: id, edits: edits) }
            return id
        }

        ids.login = try make("login", "GitHub", values: [
            "用户名": "octocat",
            "密码": "Tr0ub4dor&3-horse-battery",
            "网站": "https://github.com",
            "一次性密码": "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        ], tags: ["工作", "开源"], favorite: true)
        _ = try make("login", "Apple ID", values: ["用户名": "me@icloud.com", "密码": "correct-horse-staple-42", "网站": "https://appleid.apple.com"])
        _ = try make("login", "Figma", values: ["用户名": "design@studio.example", "密码": "Fg!8kd92-ab", "网站": "https://figma.com"], tags: ["工作"])
        _ = try make("login", "阿里云", values: ["用户名": "admin", "密码": "Fg!8kd92-ab", "网站": "https://aliyun.com"])
        ids.weak = try make("login", "论坛", values: ["用户名": "me@example.com", "密码": "p@ssw0rd", "网站": "http://forum.example.com"])
        ids.email = try make("email_account", "Outlook 邮箱", values: [
            "邮箱地址": "me@outlook.com", "密码": "outlook-pass-77", "提供商": "Microsoft",
            "IMAP 服务器": "outlook.office365.com", "IMAP 端口": "993", "SMTP 服务器": "smtp.office365.com", "SMTP 端口": "587",
        ])
        ids.note = try make("secure_note", "家里的 Wi-Fi", values: ["正文": "网络名称：Keevo-Home\n密码：purple-elephant-42\n路由器管理地址：192.168.1.1"])
        // 真实生成的 Ed25519 密钥：私钥、公钥、指纹由 Keevo 写入，Agent 策略为"每个会话确认一次"
        ids.ssh = try make("ssh_key", "GitHub SSH 密钥", values: ["主机": "github.com"], tags: ["开发"])
        _ = try vault.generateSshKey(itemId: ids.ssh)
        try vault.setSshAgentPolicy(itemId: ids.ssh, policy: "session")
        ids.api = try make("api_credential", "OpenAI API 密钥", values: [
            "提供商": "OpenAI", "Key ID": "proj_8f3a9", "Secret": "sk-proj-Xa7Hq2Lm9Pz4Rt6Vb1Nc8Dw3Ek5Fy0Gs", "作用域": "chat, embeddings",
            "端点": "https://api.openai.com/v1", "过期时间": "2026-12-21",
        ], tags: ["开发"])
        ids.database = try make("database", "生产数据库", values: [
            "引擎": "PostgreSQL", "主机": "app-db.internal", "端口": "5432", "数据库": "app", "用户名": "app", "密码": "pg-Prod-9xQ2-mZ7",
            "SSL 模式": "require", "跳板机": "bastion.example.com",
        ], tags: ["开发"])
        ids.environment = try make("environment", "my-app 环境变量", values: ["项目": "my-app"], tags: ["开发"])
        if let detail = try? vault.item(itemId: ids.environment), let dev = detail.fields.first(where: { $0.kind == "kv_list" }) {
            try vault.updateItem(itemId: ids.environment, edits: [.setFieldKv(fieldId: dev.id, entries: [
                KvInput(key: "DATABASE_URL", value: "postgres://localhost:5432/app", concealed: false),
                KvInput(key: "REDIS_URL", value: "redis://localhost:6379/0", concealed: false),
                KvInput(key: "OPENAI_API_KEY", value: "sk-dev-Q8wE2rT6yU1iO9pA", concealed: true),
            ])])
        }
        ids.twoFactor = try make("two_factor", "Cloudflare 双因素", values: [
            "发行方": "Cloudflare", "账户名": "ops@example.com",
            "一次性密码": "otpauth://totp/Cloudflare:ops?secret=GEZDGNBVGY3TQOJQ&issuer=Cloudflare",
        ])
        if let detail = try? vault.item(itemId: ids.twoFactor), let codes = detail.fields.first(where: { $0.kind == "recovery_codes" }) {
            try vault.updateItem(itemId: ids.twoFactor, edits: [.setFieldCodes(fieldId: codes.id, codes: [
                CodeInput(code: "4f2k-9xq1", used: true), CodeInput(code: "8m3n-2wpz", used: false), CodeInput(code: "c7vb-5tyr", used: false),
            ])])
        }
        return ids
    }
}
#endif
