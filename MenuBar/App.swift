import Cocoa

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private var refreshTimer: Timer?

    private var status: EngineStatus?
    private var proxyOn = false
    private var port = 8881
    private var outageChecks = 0
    private var warnedAboutOutage = false
    /// The modification date of our own executable when we started running it.
    private let launchedBinary = AppDelegate.binaryDate()

    // MARK: - lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        // If we're running from the DMG, from Downloads, or from a translocated
        // read-only path (which is where macOS puts a downloaded app after
        // "Open Anyway"), install into /Applications and relaunch from there.
        // Otherwise the launchd agents we write would point at a temporary path
        // that disappears - the app opens but the proxy never actually works.
        if relocateToApplicationsIfNeeded() { return }

        // A newer copy elsewhere is the one that runs MacDPI here. Taking the
        // engine over from it would downgrade a working install.
        if let newer = Installer.newerCopyInCharge() {
            stepAside(for: newer)
            return
        }

        // Only once we know we are the installed copy: doing this from a disk
        // image would point the engine job at a path that is about to vanish.
        Installer.bringUpToDate()

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        menu.delegate = self
        statusItem.menu = menu

        Doctor.shared.onOfferDNSFix = { [weak self] blocked in self?.offerDNSFix(blocked) }
        Doctor.shared.onOfferRulesRefresh = { [weak self] ruleset in self?.offerRulesRefresh(ruleset) }
        Doctor.shared.onNeedsAttention = { [weak self] message in self?.doctorNeedsAttention(message) }
        Doctor.shared.start()

        refresh()
        if !Installer.isConfigured {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.runFirstRunSetup() }
        }

        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    /// Ensure the app runs from /Applications, not a DMG / Downloads / translocated
    /// path. Returns true if it kicked off a relocate-and-relaunch (caller should
    /// stop setting up this instance).
    private func relocateToApplicationsIfNeeded() -> Bool {
        let bundlePath = Bundle.main.bundlePath
        let dest = "/Applications/MacDPI.app"
        let translocated = bundlePath.contains("/AppTranslocation/")
                        || bundlePath.contains("/AppleInternal/")
        let onDMG = bundlePath.hasPrefix("/Volumes/")

        // Already correctly installed and not a read-only translocated copy.
        if bundlePath == dest && !translocated { return false }
        // Running from somewhere under /Applications but not the canonical name:
        // leave it be rather than fight the user's own placement.
        if bundlePath.hasPrefix("/Applications/") && !translocated && !onDMG {
            return false
        }

        // Applications already holds this version or a newer one. Copying over
        // it would at best change nothing and at worst downgrade it - which is
        // what happens when an old copy kept beside the disk images is opened
        // by mistake - so hand over to the installed copy instead.
        if let installed = AppVersion.of(bundle: dest),
           !AppVersion.isNewer(AppVersion.current, than: installed) {
            stepAside(for: dest)
            return true
        }

        let box = NSAlert()
        box.messageText = "Move MacDPI to your Applications folder?"
        box.informativeText = """
        MacDPI needs to run from Applications so it keeps working after you close \
        it. Right now it's running from a temporary location (\(onDMG ? "the disk image" : "a download / protected path")).

        I'll copy it to Applications and reopen it from there.
        """
        box.addButton(withTitle: "Move to Applications")
        box.addButton(withTitle: "Quit")
        guard box.runModal() == .alertFirstButtonReturn else {
            NSApp.terminate(nil)
            return true
        }

        // Replace any existing copy, preserving the code signature via ditto.
        _ = shell("/bin/rm", ["-rf", dest])
        _ = shell("/usr/bin/ditto", [bundlePath, dest])
        // Clear quarantine so the relaunched copy isn't itself translocated.
        _ = shell("/usr/bin/xattr", ["-dr", "com.apple.quarantine", dest])

        guard FileManager.default.fileExists(atPath: dest + "/Contents/MacOS/MacDPI") else {
            let fail = NSAlert()
            fail.messageText = "Could not move MacDPI"
            fail.informativeText = "Please drag MacDPI onto the Applications folder "
                + "yourself, then open it from there."
            fail.runModal()
            NSApp.terminate(nil)
            return true
        }
        // An older copy may still be running from Applications. It has to go
        // first: macOS will not start a second instance of a running app, so
        // opening the new one would only bring the old one forward, and the
        // update would not take effect until the next login.
        quitOtherInstances()
        // Launch the installed copy and hand off to it.
        _ = shell("/usr/bin/open", ["-n", dest])
        NSApp.terminate(nil)
        return true
    }

    /// Hand over to an installed copy at least as new as this one, and quit.
    private func stepAside(for installed: String) {
        let theirs = AppVersion.of(bundle: installed) ?? "a newer version"
        if AppVersion.isNewer(theirs, than: AppVersion.current) {
            alert("A newer MacDPI is already installed",
                  "This copy is version \(AppVersion.current), but version \(theirs) "
                  + "is installed at \(installed). MacDPI will open that one instead. "
                  + "You can delete this copy.")
        }
        // A quarantined copy would itself be opened from a temporary, read-only
        // location by macOS, and would then try to hand over all over again.
        _ = shell("/usr/bin/xattr", ["-dr", "com.apple.quarantine", installed])
        _ = shell("/usr/bin/open", [installed])
        NSApp.terminate(nil)
    }

    private func quitOtherInstances() {
        let me = ProcessInfo.processInfo.processIdentifier
        func others() -> [NSRunningApplication] {
            NSWorkspace.shared.runningApplications.filter {
                $0.bundleIdentifier == Bundle.main.bundleIdentifier
                    && $0.processIdentifier != me
            }
        }
        others().forEach { $0.terminate() }
        for _ in 0..<20 where !others().isEmpty {
            Thread.sleep(forTimeInterval: 0.15)
        }
        // One stuck behind a dialog will not act on a polite request.
        others().forEach { $0.forceTerminate() }
    }

    private static func binaryDate() -> Date? {
        guard let path = Bundle.main.executablePath else { return nil }
        let attributes = try? FileManager.default.attributesOfItem(atPath: path)
        return attributes?[.modificationDate] as? Date
    }

    /// If the app has been replaced on disk while running - an update dragged
    /// over it in Finder - this process is still the old code, and stays so
    /// until the next login, because opening the app again only brings the
    /// running copy forward. So notice, and hand over to the new copy, which
    /// then restarts the engine on its own version (Installer.bringUpToDate).
    private func relaunchIfReplaced() {
        guard let then = launchedBinary, let now = AppDelegate.binaryDate(),
              now != then else { return }
        // Mid-copy the bundle is incomplete. A full, intact one verifies
        // against its signature; until then, look again on the next tick.
        let bundle = Bundle.main.bundlePath
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        check.arguments = ["--verify", "--deep", "--strict", bundle]
        check.standardOutput = Pipe()
        check.standardError = Pipe()
        guard (try? check.run()) != nil else { return }
        check.waitUntilExit()
        guard check.terminationStatus == 0 else { return }

        let me = ProcessInfo.processInfo.processIdentifier
        _ = shell("/usr/bin/open", ["-n", bundle, "--args", "--replace", String(me)])
        NSApp.terminate(nil)
    }

    func applicationWillTerminate(_ notification: Notification) {
        refreshTimer?.invalidate()
    }

    // MARK: - state

    private func refresh() {
        relaunchIfReplaced()
        status = EngineStatus.fetch()
        port = status?.port ?? 8881
        proxyOn = SystemProxy.isEnabled(port: port)
        updateIcon()
        checkForOutage()
    }

    /// macOS is routed through a proxy that is not answering, which means no
    /// browser on this Mac can load anything. Say so, and offer the way out.
    private func checkForOutage() {
        // Dead engine + system routed at it = nothing loads. That is true of the
        // proxy and, now, of DNS pointed at the engine's DNS server.
        guard status == nil, proxyOn || SystemDNS.isPointedAtUs() else {
            outageChecks = 0
            warnedAboutOutage = false
            return
        }
        outageChecks += 1
        // Before bothering the user, try to fix it silently. The engine agent
        // may simply not be loaded (common right after a reboot), and loading
        // it is a passwordless user-domain action. Recreate it if the plist is
        // gone, then bootstrap it. Only if it still won't answer do we nag.
        if outageChecks == 3 {
            DispatchQueue.global().async {
                Installer.bringUpToDate()
                if EngineStatus.fetch() == nil {
                    LaunchAgent.reload(LaunchAgent.engineLabel)
                }
                DispatchQueue.main.async { self.refresh() }
            }
            return
        }
        guard outageChecks >= 6, !warnedAboutOutage else { return }
        warnedAboutOutage = true

        let box = NSAlert()
        box.messageText = "MacDPI is not running"
        box.informativeText = """
        macOS is still set to route every browser through MacDPI, but its engine         is not answering - so nothing will load until this is sorted.
        """
        box.addButton(withTitle: "Restart Engine")
        box.addButton(withTitle: "Turn Protection Off")
        box.addButton(withTitle: "Ignore")
        switch box.runModal() {
        case .alertFirstButtonReturn:
            restartEngine()
        case .alertSecondButtonReturn:
            if SystemDNS.isPointedAtUs() { _ = SystemDNS.setEnabled(false) }
            if proxyOn { _ = SystemProxy.setEnabled(false, port: port) }
            refresh()
        default:
            break
        }
    }

    private enum Health { case protected, idle, down }

    private var health: Health {
        guard status != nil else { return .down }
        return proxyOn ? .protected : .idle
    }

    private func updateIcon() {
        guard let button = statusItem.button else { return }
        let (symbol, description, tip): (String, String, String) = {
            switch health {
            case .protected:
                return ("lock.shield.fill", "MacDPI protecting",
                        "MacDPI: protecting every browser")
            case .idle:
                return ("lock.shield", "MacDPI idle",
                        "MacDPI: running, but macOS is not routed through it")
            case .down:
                return ("exclamationmark.shield", "MacDPI stopped",
                        "MacDPI: the engine is not running")
            }
        }()
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: description)
        image?.isTemplate = true
        button.image = image
        button.toolTip = tip
    }

    // MARK: - menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        refresh()
        menu.removeAllItems()

        switch health {
        case .protected: addHeader("Protecting every browser")
        case .idle:      addHeader("Engine running — not routed")
        case .down:      addHeader("Engine not running")
        }

        if let status {
            addDetail("\(status.active) active · \(status.connections) connections"
                      + (status.failed > 0 ? " · \(status.failed) failed" : ""))
            addDetail("↑ \(format(status.bytesUp))   ↓ \(format(status.bytesDown))")
            if let doh = status.doh { addDetail("DNS over HTTPS: \(doh)") }
            addDetail("\(status.learnedCount) sites learned · up \(formatUptime(status.uptime))")
            if status.transparent && Transparent.daemonInstalled() {
                addDetail("Covering all apps"
                          + (status.bypassCount > 0 ? " · \(status.bypassCount) excluded" : ""))
            }
        }

        menu.addItem(.separator())

        if let st = status {
            let toggle = NSMenuItem(
                title: proxyOn ? "Turn Protection Off" : "Turn Protection On",
                action: #selector(toggleProtection), keyEquivalent: "")
            toggle.target = self
            menu.addItem(toggle)

            let allAppsOn = st.transparent && Transparent.daemonInstalled()
            let allApps = NSMenuItem(title: "Cover All Apps, Not Just Browsers",
                                     action: #selector(toggleAllApps), keyEquivalent: "")
            allApps.target = self
            allApps.state = allAppsOn ? .on : .off
            menu.addItem(allApps)
            if allAppsOn {
                let excl = NSMenuItem(
                    title: st.bypassCount > 0
                        ? "Excluded Sites (\(st.bypassCount))…"
                        : "Excluded Sites…",
                    action: #selector(editExclusions), keyEquivalent: "")
                excl.target = self
                menu.addItem(excl)
                let relay = NSMenuItem(title: "Play Games Through WARP",
                                       action: #selector(toggleRobloxRelay), keyEquivalent: "")
                relay.target = self
                relay.state = Installer.engineAgentHasRobloxRelay() ? .on : .off
                relay.toolTip = "Carries Roblox and Minecraft game connections through "
                    + "Cloudflare WARP, for networks that block or cut them."
                menu.addItem(relay)
            }

            let dnsOn = st.dnsServer && SystemDNS.isPointedAtUs()
            let dns = NSMenuItem(title: "Fix DNS for Apps That Ignore the Proxy",
                                 action: #selector(toggleDNS), keyEquivalent: "")
            dns.target = self
            dns.state = dnsOn ? .on : .off
            dns.toolTip = "Answers this Mac's own DNS lookups over DoH, for apps "
                + "(like Roblox) that resolve names themselves and fail with "
                + "\"DnsResolve\" on a network that blocks plain DNS."
            menu.addItem(dns)

            menu.addItem(strategyMenuItem())
            menu.addItem(recentMenuItem())
        } else {
            let start = NSMenuItem(title: "Start Engine",
                                   action: #selector(startEngine), keyEquivalent: "")
            start.target = self
            menu.addItem(start)
        }

        menu.addItem(.separator())
        let health = Doctor.shared.summary
        if !health.isEmpty { addDetail(health) }
        addAction("Run Diagnostics…", #selector(runDiagnostics))
        if status != nil {
            addAction("Flush DNS Cache", #selector(flushDNS))
            addAction("Forget Learned Strategies", #selector(forgetLearned))
        }
        addAction("Restart Engine", #selector(restartEngine))

        menu.addItem(.separator())
        let login = NSMenuItem(title: "Start at Login",
                               action: #selector(toggleLoginItem), keyEquivalent: "")
        login.target = self
        login.state = LaunchAgent.isInstalled(LaunchAgent.barLabel) ? .on : .off
        menu.addItem(login)
        addAction("Remove MacDPI…", #selector(uninstall))

        menu.addItem(.separator())
        addAction("Quit MacDPI", #selector(quit))
    }

    private func addHeader(_ text: String) {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.attributedTitle = NSAttributedString(
            string: text,
            attributes: [.font: NSFont.systemFont(ofSize: 13, weight: .semibold)])
        item.isEnabled = false
        menu.addItem(item)
    }

    private func addDetail(_ text: String) {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.attributedTitle = NSAttributedString(
            string: text,
            attributes: [.font: NSFont.menuFont(ofSize: 11),
                         .foregroundColor: NSColor.secondaryLabelColor])
        item.isEnabled = false
        menu.addItem(item)
    }

    private func addAction(_ title: String, _ selector: Selector) {
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: "")
        item.target = self
        menu.addItem(item)
    }

    private func strategyMenuItem() -> NSMenuItem {
        let current = status?.mode ?? "auto"
        let parent = NSMenuItem(title: "Strategy: \(current)", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        let names = ["auto", "recver", "tlsfrag", "tinyrec", "multirec",
                     "oob", "tlsfrag+oob", "multisplit+oob",
                     "multisplit", "split", "disorder", "direct"]
        for name in names {
            var title = name == "auto" ? "auto (verify each, learn)" : name
            let count = status?.strategies[name] ?? 0
            let item = NSMenuItem(title: title,
                                  action: #selector(setStrategy(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = name
            item.state = (name == current) ? .on : .off
            if count > 0 {
                // Badges only exist on Sonoma and later; older systems get the
                // count in the title rather than losing the information.
                if #available(macOS 14, *) {
                    item.badge = NSMenuItemBadge(count: count)
                } else {
                    title += "  (\(count))"
                    item.title = title
                }
            }
            submenu.addItem(item)
        }
        parent.submenu = submenu
        return parent
    }

    private func recentMenuItem() -> NSMenuItem {
        let parent = NSMenuItem(title: "Recent Sites", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        let reply = Control.call(["cmd": "recent", "limit": 20])
        let entries = (reply?["recent"] as? [[String: Any]] ?? []).reversed()
        if entries.isEmpty {
            let empty = NSMenuItem(title: "Nothing yet", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            submenu.addItem(empty)
        }
        for entry in entries {
            let host = entry["host"] as? String ?? "?"
            let strategy = entry["strategy"] as? String ?? "?"
            let item = NSMenuItem(title: "\(host)  —  \(strategy)", action: nil, keyEquivalent: "")
            item.isEnabled = false
            submenu.addItem(item)
        }
        parent.submenu = submenu
        return parent
    }

    // MARK: - formatting

    private func format(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }

    private func formatUptime(_ seconds: Double) -> String {
        let total = Int(seconds)
        if total < 60 { return "\(total)s" }
        if total < 3600 { return "\(total / 60)m" }
        if total < 86400 { return "\(total / 3600)h \((total % 3600) / 60)m" }
        return "\(total / 86400)d \((total % 86400) / 3600)h"
    }

    // MARK: - actions

    @objc private func toggleProtection() {
        Doctor.shared.userActed()
        let wanted = !proxyOn
        if wanted && status == nil {
            alert("The engine is not running",
                  "Start the engine first, then turn protection on.")
            return
        }
        if SystemProxy.setEnabled(wanted, port: port) {
            refresh()
        }
    }

    /// The Doctor found plain DNS being blocked. Offer the fix at the moment it
    /// matters, rather than waiting for the user to find the menu item.
    private func offerDNSFix(_ blocked: [String]) {
        let sites = blocked.prefix(3).joined(separator: ", ")
        // Approved before: this is the automatic fallback. Go straight to
        // switching it on; the only prompt is macOS's own password box.
        if Doctor.shared.dnsAutoFallback {
            Doctor.shared.userActed()
            let reason = "This network is blocking DNS for \(sites). MacDPI needs your "
                + "password to switch on its DNS fix automatically."
            if enableDNS(confirm: false, announce: false, reason: reason) {
                Doctor.shared.recordFix("switched the DNS fix on (this network blocks \(sites))")
                refresh()
            } else {
                Doctor.shared.deferDNSOffer()         // cancelled or failed: not again for a while
            }
            return
        }
        let box = NSAlert()
        box.messageText = "This network is blocking DNS lookups"
        box.informativeText = """
        Lookups for \(sites) fail on this network, so apps that look names up \
        themselves - Roblox, for one - won't be able to start, even though your \
        browser works through MacDPI.

        MacDPI can answer those lookups over DNS-over-HTTPS instead, and falls \
        back to the network's own DNS if it ever can't answer. From then on it \
        switches this on by itself whenever a network blocks DNS (you'll only see \
        the password prompt).
        """
        box.addButton(withTitle: "Fix It")
        box.addButton(withTitle: "Not Now")
        box.addButton(withTitle: "Don't Ask Again")
        switch box.runModal() {
        case .alertFirstButtonReturn:
            Doctor.shared.userActed()
            if !enableDNS(confirm: false) { Doctor.shared.deferDNSOffer() }
        case .alertThirdButtonReturn:
            Doctor.shared.neverOfferDNSFix()
        default:
            Doctor.shared.deferDNSOffer()
        }
    }

    private func offerRulesRefresh(_ ruleset: String) {
        let box = NSAlert()
        box.messageText = "Update the Cover All Apps rules?"
        box.informativeText = """
        This version of MacDPI has new firewall rules for Cover All Apps - for \
        example, Roblox and Minecraft games now go through Cloudflare's free WARP \
        service, so they work on networks that block or cut them. Your Mac is still \
        using the old rules. Loading the new ones needs your password once.
        """
        box.addButton(withTitle: "Update")
        box.addButton(withTitle: "Not Now")
        guard box.runModal() == .alertFirstButtonReturn else {
            Doctor.shared.declineRules(ruleset)
            return
        }
        Doctor.shared.userActed()
        if Transparent.reloadRules(ruleset: ruleset,
               reason: "MacDPI needs your password to update its Cover All Apps rules.") {
            Doctor.shared.recordFix("loaded this version's Cover All Apps rules")
        }
        refresh()
    }

    private func doctorNeedsAttention(_ message: String) {
        // The "routed through a dead MacDPI" case already has its own dialog,
        // with the password-needing buttons, in checkForOutage().
        if message.hasPrefix("Your Mac is routed") { return }
        let box = NSAlert()
        box.messageText = "MacDPI found a problem it could not fix itself"
        box.informativeText = message
        box.addButton(withTitle: "Show Diagnostics")
        box.addButton(withTitle: "Dismiss")
        if box.runModal() == .alertFirstButtonReturn { runDiagnostics() }
    }

    @objc private func runDiagnostics() {
        Doctor.shared.userActed()
        DispatchQueue.global().async {
            let findings = Doctor.shared.diagnose(fix: true, deep: true)
            let text = Doctor.shared.reportText(findings)
            DispatchQueue.main.async {
                self.refresh()
                self.showText(title: "MacDPI diagnostics", body: text)
            }
        }
    }

    @objc private func toggleDNS() {
        Doctor.shared.userActed()
        if status?.dnsServer == true && SystemDNS.isPointedAtUs() {
            disableDNS()
        } else {
            enableDNS()
        }
    }

    private func disableDNS() {
        guard SystemDNS.setEnabled(false) else { return }        // password cancelled
        // Turned off by hand: stop switching it back on automatically.
        Doctor.shared.dnsAutoFallback = false
        Doctor.shared.deferDNSOffer()
        Installer.installEngineAgent(transparent: Installer.engineAgentIsTransparent(),
                                     dns: false)
        bringEngineUp()
        refresh()
    }

    @discardableResult
    private func enableDNS(confirm: Bool = true, announce: Bool = true, reason: String? = nil) -> Bool {
        guard status != nil else {
            if announce {
                alert("The engine is not running",
                      "Start the engine first, then turn this on.")
            }
            return false
        }
        if confirm {
        let intro = NSAlert()
        intro.messageText = "Fix DNS for apps that ignore the proxy?"
        intro.informativeText = """
        Some apps - Roblox's, for one - look up names themselves before they \
        connect, so they never reach MacDPI's proxy. On a network that blocks plain \
        DNS for certain sites they stop at "DnsResolve".

        This makes MacDPI answer this Mac's DNS lookups over DNS-over-HTTPS. If \
        that ever fails it falls back to the network's own DNS. You'll be asked \
        for your password once.
        """
        intro.addButton(withTitle: "Turn On")
        intro.addButton(withTitle: "Cancel")
        guard intro.runModal() == .alertFirstButtonReturn else { return false }
        }

        // The engine has to be answering before macOS is pointed at it.
        Installer.installEngineAgent(transparent: Installer.engineAgentIsTransparent(),
                                     dns: true)
        bringEngineUp()
        guard status?.dnsServer == true else {
            if announce {
                alert("Could not start the DNS server",
                      "The engine did not start its DNS server, so nothing was changed.")
            }
            return false
        }
        guard SystemDNS.setEnabled(true, reason: reason) else { return false }   // password cancelled

        // Prove it works before leaving it on: a blocked name must now resolve.
        // If it does not, put DNS back rather than strand the Mac on a bad resolver.
        let probe = shell("/usr/bin/dscacheutil",
                          ["-q", "host", "-a", "name", "clientsettingscdn.roblox.com"])
        if probe.contains("ip_address") {
            Doctor.shared.dnsAutoFallback = true
            refresh()
            if announce {
                alert("DNS is fixed",
                      "This Mac's DNS lookups now go through MacDPI. Reopen the app that "
                      + "was failing. From now on MacDPI switches this on by itself "
                      + "whenever a network blocks DNS.")
            }
            return true
        }
        _ = SystemDNS.setEnabled(false)
        alert("DNS test failed",
              "Lookups through MacDPI did not work, so your DNS settings were put "
              + "back as they were.")
        refresh()
        return false
    }

    @objc private func toggleRobloxRelay() {
        Doctor.shared.userActed()
        let on = Installer.engineAgentHasRobloxRelay()
        if !on {
            let box = NSAlert()
            box.messageText = "Play games through Cloudflare WARP?"
            box.informativeText = """
            Some networks block games or cut them right after joining - Roblox \
            says "Lost connection to the game server", Minecraft servers time out. \
            This carries Roblox and Minecraft game connections (servers included), \
            and only those, through Cloudflare's free WARP service, inside an \
            encrypted connection MacDPI gets past the network. Everything else on \
            your Mac is unaffected. You can turn it off here at any time.

            MacDPI uses a free, anonymous WARP device it registered for this Mac \
            (no account or email), under Cloudflare's WARP terms: \
            cloudflare.com/application/terms

            Updating the firewall rules needs your password.
            """
            box.addButton(withTitle: "Turn On")
            box.addButton(withTitle: "Cancel")
            guard box.runModal() == .alertFirstButtonReturn else { return }
        }
        setRobloxRelay(!on)
    }

    private func setRobloxRelay(_ enable: Bool) {
        // The engine generates the rules from its own settings, so it is
        // restarted first, and the rules follow it.
        Installer.installEngineAgent(transparent: true, robloxRelay: enable)
        Installer.setRobloxWanted(enable)
        bringEngineUp()
        guard let reply = Control.call(["cmd": "pf_ruleset"], timeout: 5),
              let ruleset = reply["ruleset"] as? String, !ruleset.isEmpty,
              Transparent.reloadRules(ruleset: ruleset,
                  reason: "MacDPI needs your password to send games through WARP.")
        else {
            // Password cancelled (or no rules): put the engine back as it was.
            Installer.setRobloxWanted(!enable)
            Installer.installEngineAgent(transparent: true, robloxRelay: !enable)
            bringEngineUp()
            refresh()
            return
        }
        refresh()
    }

    @objc private func toggleAllApps() {
        Doctor.shared.userActed()
        let currentlyOn = (status?.transparent ?? false) && Transparent.daemonInstalled()
        if currentlyOn {
            disableAllApps()
        } else {
            enableAllApps()
        }
    }

    private func enableAllApps() {
        let intro = NSAlert()
        intro.messageText = "Cover every app?"
        intro.informativeText = """
        This redirects all app traffic on ports 80 and 443 through MacDPI using \
        the macOS firewall — not just browsers. You'll be asked for your password \
        once to load the firewall rule, and it will reload itself at every boot.

        A handful of non-web services use these ports too; if something \
        misbehaves you can exclude it, or turn this off again. Private and local \
        addresses are never touched.

        Roblox and Minecraft games (servers included) are carried through \
        Cloudflare's free WARP service too, so they work on networks that block \
        or cut them.
        """
        intro.addButton(withTitle: "Continue")
        intro.addButton(withTitle: "Cancel")
        guard intro.runModal() == .alertFirstButtonReturn else { return }

        // 1. Engine must be listening transparently before pf points at it.
        Installer.installEngineAgent(transparent: true)
        guard LaunchAgent.reload(LaunchAgent.engineLabel), waitForEngine() else {
            revertEnginePlain()
            alert("Could not start transparent mode",
                  "The engine did not come back up. Nothing was changed in the firewall.")
            return
        }

        // 2. Get the ruleset the engine generated for the current exclusions.
        guard let reply = Control.call(["cmd": "pf_ruleset"], timeout: 5),
              let ruleset = reply["ruleset"] as? String, !ruleset.isEmpty else {
            revertEnginePlain()
            alert("Could not build the firewall rules",
                  "The engine did not return a ruleset. Nothing was changed.")
            return
        }

        // 3. Load pf (the password prompt). Cancel → roll the engine back.
        guard Transparent.enable(ruleset: ruleset) else {
            revertEnginePlain()
            return   // user likely cancelled the password prompt
        }

        // 4. Prove the redirect actually captures this Mac's own traffic.
        let selftest = Control.call(["cmd": "selftest", "timeout": 5], timeout: 8)
        let captured = (selftest?["captured"] as? Bool) ?? false
        if captured {
            refresh()
            alert("All apps are covered",
                  "Every app's web traffic now goes through MacDPI. Turn this off "
                  + "or exclude specific sites any time from the menu.")
        } else {
            // Fail safe: undo everything rather than leave traffic black-holed.
            _ = Transparent.disable()
            revertEnginePlain()
            alert("Transparent mode didn't take effect",
                  "The firewall redirect didn't capture a test connection, so "
                  + "MacDPI rolled the change back to keep your network working. "
                  + "Browsers are still covered as before. This can happen if "
                  + "another firewall or VPN owns pf.")
        }
    }

    private func disableAllApps() {
        guard Transparent.disable() else { return }   // cancelled password
        revertEnginePlain()
        refresh()
        alert("Back to browsers only",
              "The firewall redirect is removed and your normal pf rules are "
              + "restored. Browsers are still protected through the system proxy.")
    }

    /// Rewrite the engine agent without --transparent and reload it.
    private func revertEnginePlain() {
        Installer.installEngineAgent(transparent: false)
        _ = LaunchAgent.reload(LaunchAgent.engineLabel)
        _ = waitForEngine()
    }

    @objc private func editExclusions() {
        let current = (Control.call(["cmd": "get_bypass"])?["bypass"] as? [String]) ?? []
        let box = NSAlert()
        box.messageText = "Excluded sites"
        box.informativeText = "One host, IP, or CIDR per line. These bypass MacDPI "
            + "entirely — use it for anything that breaks when routed, like a bank "
            + "or a work VPN. Private and local addresses are always excluded."
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 380, height: 200))
        let text = NSTextView(frame: scroll.bounds)
        text.string = current.joined(separator: "\n")
        text.isEditable = true
        text.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        text.isAutomaticQuoteSubstitutionEnabled = false
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        box.accessoryView = scroll
        box.addButton(withTitle: "Save")
        box.addButton(withTitle: "Cancel")
        guard box.runModal() == .alertFirstButtonReturn else { return }

        let entries = text.string
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        _ = Control.call(["cmd": "set_bypass", "bypass": entries])

        // Regenerate and reload the firewall rules with the new exclusions.
        if let reply = Control.call(["cmd": "pf_ruleset"], timeout: 5),
           let ruleset = reply["ruleset"] as? String, !ruleset.isEmpty {
            _ = Transparent.reloadRules(ruleset: ruleset)
        }
        refresh()
    }

    @objc private func setStrategy(_ sender: NSMenuItem) {
        guard let mode = sender.representedObject as? String else { return }
        _ = Control.call(["cmd": "set_mode", "mode": mode])
        refresh()
    }

    @objc private func flushDNS() {
        _ = Control.call(["cmd": "flush_dns"])
    }

    @objc private func forgetLearned() {
        _ = Control.call(["cmd": "forget"])
        refresh()
    }

    @objc private func startEngine() {
        Installer.installEngineAgent()
        bringEngineUp()
    }

    @objc private func restartEngine() {
        Doctor.shared.userActed()
        bringEngineUp()
    }

    private func bringEngineUp() {
        let loaded = LaunchAgent.reload(LaunchAgent.engineLabel)
        let running = waitForEngine()
        if !running {
            let detail = loaded
                ? "The job is loaded but the engine is not answering."
                : "launchd would not load the engine job."
            showText(title: "The engine did not start",
                     body: detail + "\n\nLast lines of the log:\n\n"
                        + ((try? String(contentsOfFile: Paths.logPath, encoding: .utf8))
                            .map { String($0.suffix(2000)) } ?? "No log was written."))
        }
    }

    @discardableResult
    private func waitForEngine() -> Bool {
        for _ in 0..<30 {
            if Control.isRunning {
                refresh()
                return true
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        refresh()
        return false
    }

    @objc private func toggleLoginItem() {
        if LaunchAgent.isInstalled(LaunchAgent.barLabel) {
            LaunchAgent.remove(LaunchAgent.barLabel)
        } else {
            Installer.installMenuBarAgent()
        }
    }

    @objc private func uninstall() {
        let confirm = NSAlert()
        confirm.messageText = "Remove MacDPI?"
        confirm.informativeText = "This turns off the system proxy, stops the engine "
            + "and removes it from login. The app itself stays in your Applications "
            + "folder for you to delete."
        confirm.addButton(withTitle: "Remove")
        confirm.addButton(withTitle: "Cancel")
        guard confirm.runModal() == .alertFirstButtonReturn else { return }

        // A removal must stay removed: stop the doctor before it can "repair" it.
        Doctor.shared.stop()
        if Transparent.daemonInstalled() {
            _ = Transparent.disable()
        }
        if SystemProxy.isEnabled(port: port) {
            _ = SystemProxy.setEnabled(false, port: port)
        }
        if SystemDNS.isPointedAtUs() {
            _ = SystemDNS.setEnabled(false)
        }
        LaunchAgent.remove(LaunchAgent.engineLabel)
        LaunchAgent.remove(LaunchAgent.barLabel)
        Installer.clearConfigured()   // a real removal: next open is a fresh setup
        alert("MacDPI removed", "Your network settings are back to normal.")
        NSApp.terminate(nil)
    }

    @objc private func quit() {
        NSApp.terminate(nil)
    }

    // MARK: - first run

    private func runFirstRunSetup() {
        let welcome = NSAlert()
        welcome.messageText = "Set up MacDPI"
        welcome.informativeText = """
        MacDPI runs a small proxy on this Mac and points Safari, Chrome and every \
        other browser at it, so blocked sites load in every tab.

        Setting up will:
          •  install the engine so it starts at login
          •  ask for your password once, to change the system proxy setting
          •  register a free, anonymous Cloudflare WARP device for this Mac \
        (no account or email; Cloudflare's WARP terms apply), used only for \
        Roblox and Minecraft games when Cover All Apps is on

        You can undo all of it later from the menu bar.
        """
        welcome.addButton(withTitle: "Set Up")
        welcome.addButton(withTitle: "Not Now")
        guard welcome.runModal() == .alertFirstButtonReturn else { return }

        guard Paths.findPython() != nil else {
            offerCommandLineTools()
            return
        }
        guard Paths.engineIsPresent else {
            alert("This copy of MacDPI is incomplete",
                  "The engine is missing from the app bundle. Download MacDPI again.")
            return
        }

        Installer.installEngineAgent()
        Installer.installMenuBarAgent()
        Installer.markConfigured()
        bringEngineUp()
        guard status != nil else { return }

        if SystemProxy.setEnabled(true, port: port) {
            refresh()
            alert("MacDPI is on",
                  "Every browser on this Mac now goes through it. "
                  + "The shield in your menu bar shows the current state.")
        } else {
            alert("Almost done",
                  "The engine is running, but the system proxy was not changed. "
                  + "Choose “Turn Protection On” from the menu bar when you are ready.")
        }
    }

    private func offerCommandLineTools() {
        let prompt = NSAlert()
        prompt.messageText = "Python 3 is needed"
        prompt.informativeText = """
        MacDPI's engine runs on Python 3, which this Mac does not have yet. \
        Apple ships it as part of the Command Line Tools.

        Install them, then open MacDPI again.
        """
        prompt.addButton(withTitle: "Install Command Line Tools")
        prompt.addButton(withTitle: "Cancel")
        if prompt.runModal() == .alertFirstButtonReturn {
            shell("/usr/bin/xcode-select", ["--install"])
        }
    }

    // MARK: - alerts

    private func alert(_ title: String, _ body: String) {
        let box = NSAlert()
        box.messageText = title
        box.informativeText = body
        box.runModal()
    }

    private func showText(title: String, body: String) {
        let box = NSAlert()
        box.messageText = title
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 620, height: 320))
        let text = NSTextView(frame: scroll.bounds)
        text.string = body
        text.isEditable = false
        text.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        box.accessoryView = scroll
        box.runModal()
    }
}
