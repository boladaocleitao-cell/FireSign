import Foundation
import Security

struct Cert: Codable, Identifiable {
    var id = UUID()
    var name: String
}

enum Fail: LocalizedError {
    case msg(String)
    var errorDescription: String? { if case .msg(let m) = self { return m }; return nil }
}

enum Paths {
    static let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    static func dir(_ n: String) -> URL {
        let u = docs.appendingPathComponent(n)
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }
    static func p12(_ c: Cert) -> URL { dir("Certs").appendingPathComponent("\(c.id).p12") }
    static func prov(_ c: Cert) -> URL { dir("Certs").appendingPathComponent("\(c.id).mobileprovision") }
}

enum Keychain {
    private static func query(_ k: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "FireSign", kSecAttrAccount as String: k]
    }
    static func set(_ v: String, _ k: String) {
        SecItemDelete(query(k) as CFDictionary)
        var q = query(k)
        q[kSecValueData as String] = Data(v.utf8)
        SecItemAdd(q as CFDictionary, nil)
    }
    static func get(_ k: String) -> String {
        var q = query(k)
        q[kSecReturnData as String] = true
        var out: AnyObject?
        SecItemCopyMatching(q as CFDictionary, &out)
        return (out as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }
    static func delete(_ k: String) { SecItemDelete(query(k) as CFDictionary) }
}

// Copia um arquivo escolhido no app Arquivos
func importFile(_ src: URL, to dst: URL) throws {
    let scoped = src.startAccessingSecurityScopedResource()
    defer { if scoped { src.stopAccessingSecurityScopedResource() } }
    try? FileManager.default.removeItem(at: dst)
    try FileManager.default.copyItem(at: src, to: dst)
}

@MainActor final class Store: ObservableObject {
    @Published var certs: [Cert] = [] {
        didSet { UserDefaults.standard.set(try? JSONEncoder().encode(certs), forKey: "certs") }
    }
    @Published var ipas: [URL] = []
    @Published var signed: [URL] = []

    init() {
        if let d = UserDefaults.standard.data(forKey: "certs") {
            certs = (try? JSONDecoder().decode([Cert].self, from: d)) ?? []
        }
        reload()
    }
    func reload() {
        let list = { (n: String) in ((try? FileManager.default.contentsOfDirectory(at: Paths.dir(n), includingPropertiesForKeys: nil)) ?? []).filter { $0.pathExtension == "ipa" } }
        ipas = list("IPAs"); signed = list("Signed")
    }
    func addCert(name: String, p12: URL, prov: URL, password: String) throws {
        let c = Cert(name: name)
        try importFile(p12, to: Paths.p12(c))
        try importFile(prov, to: Paths.prov(c))
        var items: CFArray?
        let status = SecPKCS12Import(try Data(contentsOf: Paths.p12(c)) as CFData, [kSecImportExportPassphrase as String: password] as CFDictionary, &items)
        guard status == errSecSuccess else { throw Fail.msg("Senha errada ou .p12 inválido (\(status))") }
        Keychain.set(password, c.id.uuidString)
        certs.append(c)
    }
    func remove(_ c: Cert) {
        try? FileManager.default.removeItem(at: Paths.p12(c))
        try? FileManager.default.removeItem(at: Paths.prov(c))
        Keychain.delete(c.id.uuidString)
        certs.removeAll { $0.id == c.id }
    }
}
