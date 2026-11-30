// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）
//
// 应用包内置的 Chrome 扩展（docs/alpha/install.md §4，设计稿"macOS · 安装 Chrome 扩展（拖放）"）。
//
// 扩展没有上架 Chrome 应用商店，只能以"加载已解压的扩展程序"安装：Chrome 不复制文件，每次都从用户选的文件夹读取，
// 文件夹被删除或移动，扩展就失效。商店以外的 .crx 在 macOS 上会被 Chrome 停用（实测 Chrome 158：suspiciousInstall）。
// 因此由 Keevo 保管这个文件夹：扩展随应用包发布（Contents/Resources/chrome-extension），启动时放到数据目录下的
// extension/，应用更新后随之覆盖；用户把它从 Keevo 拖到 chrome://extensions 即可，不需要下载、解压或挑选文件夹。

import CryptoKit
import Foundation

enum BundledExtension {
    /// 应用包内的扩展。不是从打包的 Keevo.app 运行时为 `nil`。
    static var bundled: URL? {
        let url = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/chrome-extension", isDirectory: true)
        return FileManager.default.fileExists(atPath: url.appendingPathComponent("manifest.json").path) ? url : nil
    }

    /// Chrome 加载扩展的位置：`~/Library/Application Support/Keevo/extension`。位置固定，Chrome 才能一直找到它。
    static var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Keevo/extension", isDirectory: true)
    }

    /// 已放好、可以拖给 Chrome 的扩展文件夹；没有时为 `nil`。
    static var installed: URL? {
        FileManager.default.fileExists(atPath: directory.appendingPathComponent("manifest.json").path) ? directory : nil
    }

    /// 已放好的扩展的版本（清单中的 `version_name`，没有时为 `version`）。
    static var version: String? {
        guard let dir = installed,
              let data = try? Data(contentsOf: dir.appendingPathComponent("manifest.json")),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return (json["version_name"] as? String) ?? (json["version"] as? String)
    }

    private static let digestKey = "extension.digest"
    /// 扩展文件被新版本覆盖过：值为新的版本号。Chrome 不会自己重新加载，"设置 → 浏览器"据此提示用户。
    static let reloadNoticeKey = "extension.reloadNotice"

    /// 把应用包内的扩展放到 `directory`。内容没有变化时什么都不做；覆盖了旧版本时记下提示。
    static func sync() {
        guard let source = bundled, let digest = digest(of: source) else { return }
        let defaults = UserDefaults.standard
        let previous = defaults.string(forKey: digestKey)
        if installed != nil, previous == digest { return }
        let fm = FileManager.default
        let parent = directory.deletingLastPathComponent()
        let staging = parent.appendingPathComponent("extension.new", isDirectory: true)
        do {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
            try? fm.removeItem(at: staging)
            try fm.copyItem(at: source, to: staging)
            let replacing = installed != nil
            if fm.fileExists(atPath: directory.path) {
                // 整个文件夹一次换掉：Chrome 不会读到新旧文件各一半的目录
                _ = try fm.replaceItemAt(directory, withItemAt: staging)
            } else {
                try fm.moveItem(at: staging, to: directory)
            }
            defaults.set(digest, forKey: digestKey)
            if replacing, previous != nil, let version {
                defaults.set(version, forKey: reloadNoticeKey)
            }
        } catch {
            try? fm.removeItem(at: staging)
        }
    }

    /// 文件夹内容的摘要：各文件的相对路径与内容（按路径排序）。
    private static func digest(of root: URL) -> String? {
        guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey]) else { return nil }
        var files: [(String, URL)] = []
        let prefix = root.standardizedFileURL.path + "/"
        for case let url as URL in walker {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true else { continue }
            files.append((String(url.standardizedFileURL.path.dropFirst(prefix.count)), url))
        }
        var hasher = SHA256()
        for (path, url) in files.sorted(by: { $0.0 < $1.0 }) {
            guard let data = try? Data(contentsOf: url) else { return nil }
            hasher.update(data: Data(path.utf8))
            hasher.update(data: Data([0]))
            hasher.update(data: Data(SHA256.hash(data: data)))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
