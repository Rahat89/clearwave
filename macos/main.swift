// Clearwave: native macOS shell. Hosts the UI in a window and runs the scanner
// (server.py) as a child process, so macOS privacy permissions belong to this app.
import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var server: Process?
    var home: URLRequest?
    let key = UUID().uuidString
    let bg = NSColor(red: 0x0D / 255.0, green: 0x11 / 255.0, blue: 0x17 / 255.0, alpha: 1)

    func applicationDidFinishLaunching(_ note: Notification) {
        buildMenu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "Clearwave"
        window.titlebarAppearsTransparent = true
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = bg
        window.minSize = NSSize(width: 1040, height: 660)
        window.center()
        window.setFrameAutosaveName("ClearwaveMain")

        web = WKWebView(frame: window.contentView!.bounds, configuration: WKWebViewConfiguration())
        web.autoresizingMask = [.width, .height]
        web.setValue(false, forKey: "drawsBackground")
        web.navigationDelegate = self
        window.contentView = web
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        startServer()
    }

    func startServer() {
        guard let script = Bundle.main.path(forResource: "server", ofType: "py") else {
            return fail("The app bundle is missing its scanner.")
        }
        guard let python = findPython() else {
            return fail("Clearwave needs Python 3, which comes with Apple's developer tools.<br><br>Open Terminal, run <code>xcode-select --install</code>, then reopen Clearwave.")
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: python)
        p.arguments = ["-B", script]
        var env = ProcessInfo.processInfo.environment
        env["CLEARWAVE_KEY"] = key
        env["CLEARWAVE_VERSION"] = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        var buffer = Data()
        out.fileHandleForReading.readabilityHandler = { [weak self] handle in
            buffer.append(handle.availableData)
            guard let text = String(data: buffer, encoding: .utf8), let line = text.split(separator: "\n").first,
                  line.hasPrefix("CLEARWAVE "), let port = Int(line.dropFirst(10)) else { return }
            handle.readabilityHandler = nil
            DispatchQueue.main.async {
                guard let self = self else { return }
                // The scanner only serves the interface to a request carrying this launch's key.
                var req = URLRequest(url: URL(string: "http://127.0.0.1:\(port)/")!)
                req.setValue(self.key, forHTTPHeaderField: "X-Clearwave-Key")
                self.home = req
                self.web.load(req)
            }
        }
        p.terminationHandler = { [weak self] proc in
            if proc.terminationStatus != 0 && proc.terminationReason == .exit {
                DispatchQueue.main.async { self?.fail("The scanner stopped unexpectedly.") }
            }
        }
        do { try p.run(); server = p } catch { fail("Couldn't start the scanner: \(error.localizedDescription)") }
    }

    /// /usr/bin/python3 is only a real Python once the Xcode command line tools are installed;
    /// before that it is a stub that pops up an install dialog. Fall back to other common installs.
    func findPython() -> String? {
        let fm = FileManager.default
        var candidates: [String] = []
        if fm.fileExists(atPath: "/Library/Developer/CommandLineTools/usr/bin/python3")
            || fm.fileExists(atPath: "/Applications/Xcode.app/Contents/Developer/usr/bin/python3") {
            candidates.append("/usr/bin/python3")
        }
        candidates += ["/opt/homebrew/bin/python3", "/usr/local/bin/python3",
                       "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"]
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    func fail(_ message: String) {
        let html = "<body style='background:#0D1117;color:#E6EDF3;font:14px/1.6 -apple-system;display:flex;align-items:center;justify-content:center;text-align:center;height:100vh;margin:0 60px'><div>\(message)</div></body>"
        web.loadHTMLString(html, baseURL: nil)
    }

    // Open links to other sites in the browser, never inside the app window.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = action.request.url, let host = url.host, host != "127.0.0.1" {
            NSWorkspace.shared.open(url)
            return decisionHandler(.cancel)
        }
        decisionHandler(.allow)
    }

    @objc func reload() { if let home = home { web.load(home) } }

    func buildMenu() {
        let main = NSMenu()
        let app = NSMenu()
        app.addItem(withTitle: "About Clearwave", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "Hide Clearwave", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "Quit Clearwave", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let view = NSMenu(title: "View")
        view.addItem(withTitle: "Reload", action: #selector(reload), keyEquivalent: "r")
        let win = NSMenu(title: "Window")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        for menu in [app, edit, view, win] {
            let item = NSMenuItem()
            item.submenu = menu
            main.addItem(item)
        }
        NSApp.mainMenu = main
        NSApp.windowsMenu = win
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ note: Notification) { server?.terminate() }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
