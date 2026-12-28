import Foundation
import ZIPFoundation
import Zsign

struct SignOptions {
    var name = "", bundleID = "", version = ""
    var removePlugins = false, fileSharing = false, compress = false
}

enum Signer {
    static func sign(ipa: URL, cert: Cert, password: String, o: SignOptions) throws -> URL {
        let fm = FileManager.default
        let work = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: work) }
        try fm.unzipItem(at: ipa, to: work)
        let payload = work.appendingPathComponent("Payload")
        guard let app = try fm.contentsOfDirectory(at: payload, includingPropertiesForKeys: nil).first(where: { $0.pathExtension == "app" })
        else { throw Fail.msg("IPA sem .app dentro de Payload") }

        let plistURL = app.appendingPathComponent("Info.plist")
        guard let info = NSMutableDictionary(contentsOf: plistURL) else { throw Fail.msg("Info.plist ilegível") }
        let oldID = info["CFBundleIdentifier"] as? String ?? ""
        if !o.name.isEmpty { info["CFBundleDisplayName"] = o.name; info["CFBundleName"] = o.name }
        if !o.version.isEmpty { info["CFBundleShortVersionString"] = o.version }
        if !o.bundleID.isEmpty { info["CFBundleIdentifier"] = o.bundleID }
        if o.fileSharing { info["UIFileSharingEnabled"] = true; info["LSSupportsOpeningDocumentsInPlace"] = true }
        info.removeObject(forKey: "UISupportedDevices")
        try info.write(to: plistURL)

        let plugins = app.appendingPathComponent("PlugIns")
        if o.removePlugins {
            try? fm.removeItem(at: plugins)
        } else if !o.bundleID.isEmpty {
            for ext in (try? fm.contentsOfDirectory(at: plugins, includingPropertiesForKeys: nil)) ?? [] {
                let u = ext.appendingPathComponent("Info.plist")
                guard let p = NSMutableDictionary(contentsOf: u), let id = p["CFBundleIdentifier"] as? String else { continue }
                p["CFBundleIdentifier"] = id.replacingOccurrences(of: oldID, with: o.bundleID)
                try p.write(to: u)
            }
        }

        // Apaga a assinatura antiga para conferir se a nova foi criada
        let signature = app.appendingPathComponent("_CodeSignature")
        try? fm.removeItem(at: signature)
        _ = Zsign.sign(appPath: app.path, provisionPath: Paths.prov(cert).path,
                       p12Path: Paths.p12(cert).path, p12Password: password,
                       entitlementsPath: "", removeProvision: true,
                       completion: { _ in })
        guard fm.fileExists(atPath: signature.appendingPathComponent("CodeResources").path)
        else { throw Fail.msg("zsign falhou. Confira certificado e perfil.") }

        let base = ipa.deletingPathExtension().lastPathComponent
        let out = Paths.dir("Signed").appendingPathComponent("\(base)-signed.ipa")
        try? fm.removeItem(at: out)
        try fm.zipItem(at: payload, to: out, compressionMethod: o.compress ? .deflate : .none)
        return out
    }

    static func info(of ipa: URL) throws -> (id: String, name: String, version: String) {
        let zip = try Archive(url: ipa, accessMode: .read)
        guard let e = zip.first(where: { $0.path.split(separator: "/").count == 3 && $0.path.hasSuffix(".app/Info.plist") })
        else { throw Fail.msg("Info.plist não encontrado") }
        var data = Data()
        _ = try zip.extract(e) { data.append($0) }
        let p = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] ?? [:]
        return (p["CFBundleIdentifier"] as? String ?? "", p["CFBundleDisplayName"] as? String ?? p["CFBundleName"] as? String ?? "App",
                p["CFBundleShortVersionString"] as? String ?? "1.0")
    }
}
