import SwiftUI
import UniformTypeIdentifiers

@main struct FireSignApp: App {
    @StateObject var store = Store()
    var body: some Scene {
        WindowGroup {
            TabView {
                Library().tabItem { Label("Apps", systemImage: "square.stack.fill") }
                Certificates().tabItem { Label("Certificados", systemImage: "checkmark.seal.fill") }
                SettingsView().tabItem { Label("Ajustes", systemImage: "gearshape.fill") }
            }
            .environmentObject(store)
            .accentColor(.orange)
        }
    }
}

func type(_ ext: String) -> UTType { UTType(filenameExtension: ext) ?? .data }

struct Library: View {
    @EnvironmentObject var store: Store
    @State private var picking = false
    @State private var error: String?
    var body: some View {
        NavigationView {
            List {
                Section(header: Text("Importados")) {
                    ForEach(store.ipas, id: \.self) { u in
                        NavigationLink(u.lastPathComponent) { SignView(ipa: u) }
                    }.onDelete { delete($0, store.ipas) }
                }
                Section(header: Text("Assinados (toque para instalar)")) {
                    ForEach(store.signed, id: \.self) { u in
                        Button(u.lastPathComponent) {
                            do { try Installer.shared.install(u) } catch { self.error = error.localizedDescription }
                        }
                    }.onDelete { delete($0, store.signed) }
                }
                if let error { Text(error).foregroundColor(.red) }
            }
            .navigationTitle("🔥 FireSign")
            .toolbar { Button { picking = true } label: { Image(systemName: "plus") } }
            .fileImporter(isPresented: $picking, allowedContentTypes: [type("ipa")]) { r in
                do {
                    let u = try r.get()
                    try importFile(u, to: Paths.dir("IPAs").appendingPathComponent(u.lastPathComponent))
                    store.reload()
                } catch { self.error = error.localizedDescription }
            }
        }
    }
    func delete(_ i: IndexSet, _ list: [URL]) {
        i.forEach { try? FileManager.default.removeItem(at: list[$0]) }
        store.reload()
    }
}

struct SignView: View {
    @EnvironmentObject var store: Store
    let ipa: URL
    @State private var o = SignOptions()
    @State private var certID: UUID?
    @State private var busy = false
    @State private var status = ""
    @AppStorage("removePlugins") var removePlugins = false
    @AppStorage("fileSharing") var fileSharing = false
    @AppStorage("compress") var compress = false
    var body: some View {
        Form {
            Picker("Certificado", selection: $certID) {
                Text("Escolha").tag(UUID?.none)
                ForEach(store.certs) { Text($0.name).tag(UUID?.some($0.id)) }
            }
            Section(header: Text("Vazio = manter original")) {
                TextField("Nome", text: $o.name)
                TextField("Bundle ID", text: $o.bundleID).autocapitalization(.none)
                TextField("Versão", text: $o.version)
            }
            Button(busy ? "Assinando..." : "Assinar", action: run).disabled(busy || certID == nil)
            Text(status)
        }
        .navigationTitle("Assinar")
    }
    func run() {
        guard let cert = store.certs.first(where: { $0.id == certID }) else { return }
        var opts = o
        opts.removePlugins = removePlugins; opts.fileSharing = fileSharing; opts.compress = compress
        let password = Keychain.get(cert.id.uuidString), file = ipa, final = opts
        busy = true
        Task {
            do {
                _ = try await Task.detached { try Signer.sign(ipa: file, cert: cert, password: password, o: final) }.value
                status = "Assinado! Volte e toque nele para instalar."
                store.reload()
            } catch { status = error.localizedDescription }
            busy = false
        }
    }
}

struct Certificates: View {
    @EnvironmentObject var store: Store
    @State private var name = ""
    @State private var password = ""
    @State private var p12: URL?
    @State private var prov: URL?
    @State private var picking = false
    @State private var wantsP12 = true
    @State private var error = ""
    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Salvos")) {
                    ForEach(store.certs) { Text($0.name) }
                        .onDelete { $0.map { store.certs[$0] }.forEach(store.remove) }
                }
                Section(header: Text("Novo")) {
                    TextField("Apelido", text: $name)
                    Button(p12?.lastPathComponent ?? "Escolher .p12") { wantsP12 = true; picking = true }
                    Button(prov?.lastPathComponent ?? "Escolher .mobileprovision") { wantsP12 = false; picking = true }
                    SecureField("Senha do .p12", text: $password)
                    Button("Salvar", action: save).disabled(name.isEmpty || p12 == nil || prov == nil)
                    Text(error).foregroundColor(.red)
                }
            }
            .navigationTitle("Certificados")
            .fileImporter(isPresented: $picking, allowedContentTypes: [type(wantsP12 ? "p12" : "mobileprovision")]) { r in
                if let u = try? r.get() { if wantsP12 { p12 = u } else { prov = u } }
            }
        }
    }
    func save() {
        guard let p12, let prov else { return }
        do {
            try store.addCert(name: name, p12: p12, prov: prov, password: password)
            name = ""; password = ""; self.p12 = nil; self.prov = nil; error = ""
        } catch { self.error = error.localizedDescription }
    }
}

struct SettingsView: View {
    @AppStorage("removePlugins") var removePlugins = false
    @AppStorage("fileSharing") var fileSharing = false
    @AppStorage("compress") var compress = false
    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Assinatura")) {
                    Toggle("Remover extensões (PlugIns)", isOn: $removePlugins)
                    Toggle("Ativar compartilhamento de arquivos", isOn: $fileSharing)
                    Toggle("Comprimir IPA (mais lento)", isOn: $compress)
                }
            }
            .navigationTitle("Ajustes")
        }
    }
}
