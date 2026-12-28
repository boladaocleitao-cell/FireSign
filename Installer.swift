import Network
import UIKit

// Servidor local que entrega o IPA; o manifest HTTPS vem de api.palera.in
final class Installer {
    static let shared = Installer()
    private var listener: NWListener?
    private var task = UIBackgroundTaskIdentifier.invalid

    func install(_ ipa: URL) throws {
        let i = try Signer.info(of: ipa)
        listener?.cancel()
        let l = try NWListener(using: .tcp, on: .any)
        l.newConnectionHandler = { [weak self] c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                self?.reply(c, ipa, head: data?.starts(with: Data("HEAD".utf8)) ?? false)
            }
        }
        l.stateUpdateHandler = { state in
            guard case .ready = state, let port = l.port else { return }
            var m = URLComponents(string: "https://api.palera.in/genPlist")!
            m.queryItems = [.init(name: "bundleid", value: i.id), .init(name: "name", value: i.name),
                            .init(name: "version", value: i.version), .init(name: "fetchurl", value: "http://127.0.0.1:\(port.rawValue)/app.ipa")]
            let enc = m.url!.absoluteString.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
            DispatchQueue.main.async {
                UIApplication.shared.endBackgroundTask(self.task)
                self.task = UIApplication.shared.beginBackgroundTask()
                UIApplication.shared.open(URL(string: "itms-services://?action=download-manifest&url=\(enc)")!)
            }
        }
        listener = l
        l.start(queue: .global())
    }

    private func reply(_ c: NWConnection, _ file: URL, head: Bool) {
        guard let h = try? FileHandle(forReadingFrom: file),
              let size = try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return c.cancel() }
        let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: \(size)\r\nConnection: close\r\n\r\n"
        func next() {
            let chunk = h.readData(ofLength: 262_144)
            if chunk.isEmpty { return c.send(content: nil, isComplete: true, completion: .contentProcessed { _ in c.cancel() }) }
            c.send(content: chunk, completion: .contentProcessed { e in if e == nil { next() } else { c.cancel() } })
        }
        c.send(content: Data(header.utf8), completion: .contentProcessed { _ in
            if head { c.cancel() } else { next() }
        })
    }
}
