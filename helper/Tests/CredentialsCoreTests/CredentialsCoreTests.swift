import Foundation
import Testing

@testable import CredentialsCore

let catalog = Catalog(
  credentials: [
    "tracker": Credential(
      description: "", kind: .apiKey, service: "s", hosts: ["api.tracker.example", "*.eu.example"],
      grants: ["work"]),
    "models": Credential(description: "", kind: .apiKey, service: "s", grants: ["global"]),
  ],
  groups: ["work": ["github.com/work-org/*"]])

@Test func grantsFollowRemoteGroupsAndRejectOtherProjects() {
  for remote in [
    "git@github.com:Work-Org/app.git", "https://github.com/work-org/app", "ssh://git@github.com/work-org/app/",
  ] {
    #expect(catalog.isGranted("tracker", remotes: [remote]))
  }
  for remote in [
    "https://github.com/work-org-evil/app", "https://github.com/work-org/app/extra",
    "https://github.com.evil/work-org/app", "https://github.com/other/work-org",
  ] {
    #expect(!catalog.isGranted("tracker", remotes: [remote]))
  }
  #expect(!catalog.isGranted("tracker", remotes: []))
  #expect(catalog.isGranted("models", remotes: []))
  #expect(!catalog.isGranted("missing", remotes: ["https://github.com/work-org/app"]))
}

@Test func requestsRefuseHostsOutsideTheAllowList() throws {
  let credential = try catalog.credential("tracker")
  func check(_ url: String) -> String? {
    do {
      _ = try Requester.validate(HTTPRequest(method: "GET", url: url), credential: credential)
      return nil
    } catch let error as CredentialError {
      return error.code
    } catch {
      return "other"
    }
  }
  #expect(check("https://api.tracker.example/graphql") == nil)
  #expect(check("https://eu.example/") == nil)
  #expect(check("https://a.b.eu.example/") == nil)
  #expect(check("https://sub.api.tracker.example/graphql") == "host-not-allowed")
  #expect(check("https://api.tracker.example.evil/graphql") == "host-not-allowed")
  #expect(check("https://evileu.example/") == "host-not-allowed")
  #expect(check("http://api.tracker.example/graphql") == "invalid-url")
  #expect(check("not a url") == "invalid-url")
}

@Test func promptTextRejectsSpoofedMetadata() {
  for hosts in [["api.example.com", "*.example.org"]] {
    #expect((try? Catalog.validateHosts(hosts)) != nil)
  }
  for hosts in [["a] → [b"], ["x.example\nevil"], ["a.example\n"], ["*evil"], Array(repeating: "a.example", count: 17)] {
    #expect((try? Catalog.validateHosts(hosts)) == nil)
  }
  #expect((try? Catalog.validatePatterns(["github.com/org/*"])) != nil)
  #expect((try? Catalog.validatePatterns(["github.com/org/*; granted: none"])) == nil)
  #expect((try? Catalog.validatePlain("ok", field: "service")) != nil)
  #expect((try? Catalog.validatePlain("a\nb", field: "service")) == nil)
  #expect((try? Catalog.validatePlain("a\u{2028}b", field: "service")) == nil)
  #expect(
    (try? Catalog.validatePlain("a" + String(repeating: "\u{0301}", count: 300), field: "service")) == nil)
}

@Test func redactionCoversPlainAndEncodedForms() {
  let secret = "sk-or-v1/abc+dé ~x=="
  let redactor = Redactor(values: [("models", secret), ("pin", "1234567")])
  let base64 = Data(secret.utf8).base64EncodedString()
  let urlSafe = base64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
  let strict = "sk-or-v1%2Fabc%2Bd%C3%A9%20~x%3D%3D"
  let forms = [
    secret, base64, urlSafe, strict, Redactor.lowercaseEscapes(strict),
    strict.replacingOccurrences(of: "%20", with: "+"), secret.replacingOccurrences(of: "/", with: "\\/"),
    Redactor.lowercaseEscapes(strict).replacingOccurrences(of: "%20", with: "+"),
  ] + [base64].filter { $0.contains("/") }.map { $0.replacingOccurrences(of: "/", with: "\\/") }
  for form in forms {
    let result = redactor.redact("before \(form) after")
    #expect(result.text == "before [cred:models] after", "form: \(form)")
    #expect(result.names == ["models"])
  }
  #expect(redactor.redact("code 1234567").text == "code 1234567")
}

@Test func shortActivePasswordCannotEscapeWithoutChangingGlobalRedactionPolicy() {
  let global = Redactor(values: [("short", "a/+")])
  let active = global.includingActionSecret(name: "active", value: "a/+")
  #expect(Redactor.minimumLength == 8)
  #expect(Redactor.redactedKinds == [.apiKey, .appPassword])
  #expect(global.redact("a/+").text == "a/+")
  for form in ["a/+", "a\\/+", "YS8r", "a%2F%2B", "a%2f%2b"] {
    #expect(active.redact(form).text == "[cred:active]")
  }
  let combined = Redactor(values: [("long", "ordinary-secret-123")])
    .includingActionSecret(name: "active", value: "a/+")
  #expect(combined.longestForm >= Data("ordinary-secret-123".utf8).base64EncodedString().utf8.count)
  let cutoff = 1_000_000
  let text = String(repeating: "x", count: cutoff - 1) + "a%2F%2B"
  let buffered = String(decoding: Data(text.utf8).prefix(cutoff + combined.longestForm), as: UTF8.self)
  let redacted = Data(combined.redact(buffered).text.utf8).prefix(cutoff)
  #expect(!String(decoding: redacted, as: UTF8.self).contains("a%"))
}

@Test func leakScanFindsRegisteredAndUnknownKeysOnly() {
  let registered = "sk-or-v1-Zq8Wm3Rt7Yp2Lk5Hn9Bv4Cx6Dj1Fg0Ss8Ee3Aa7Uu2Ii5Oo9"
  let unknown = "lin_api_Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUi"
  let scanner = LeakScanner(redactor: Redactor(values: [("router", registered)]))
  let encoded = Data(registered.utf8).base64EncodedString()
  let text = "{\"text\":\"\(encoded) and \(registered) then \(unknown); task-sk-" + String(repeating: "x", count: 40) + "\"}"
  let findings = scanner.scan(Data(text.utf8))
  #expect(findings.names == ["router"])
  #expect(findings.unknown == [LeakScanner.fingerprint(unknown): "lin_api_"])
  #expect(findings.registered == [LeakScanner.fingerprint(registered): "router"])
  let scrubbed = String(decoding: scanner.scrub(Data(text.utf8)), as: UTF8.self)
  #expect(!scrubbed.contains(registered) && !scrubbed.contains(encoded) && !scrubbed.contains(unknown))
  let rescanned = scanner.scan(Data(scrubbed.utf8))
  #expect(rescanned.names == findings.names && rescanned.unknown == findings.unknown)
  #expect(scanner.scan(Data("no keys here: sk-short".utf8)).isEmpty)
}

@Test func liveRedactionUsesTheSessionScrubPolicy() {
  let registered = "sk-or-v1-Zq8Wm3Rt7Yp2Lk5Hn9Bv4Cx6Dj1Fg0Ss8Ee3Aa7Uu2Ii5Oo9"
  let unknown = "hf_Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUiR"
  let scanner = LeakScanner(redactor: Redactor(values: [("router", registered)]))
  let text = "\(registered) and \(unknown)"
  let live = scanner.scrub(text, labelPrefix: "cred")
  let session = String(decoding: scanner.scrub(Data(text.utf8)), as: UTF8.self)
  #expect(live.text == session.replacingOccurrences(of: "[cred-scrubbed:", with: "[cred:"))
  #expect(live.names == ["router"] && live.unknown == [LeakScanner.fingerprint(unknown)])
  #expect(scanner.fingerprints(in: ["{\"access\":\"\(unknown)\"}"]) == Set(scanner.scan(Data(text.utf8)).unknown.keys))
}

@Test func scrubLabelsAKeyThatExtendsAnotherKey() {
  let short = "hf_Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUiR"
  let long = short + "Zt4Wq"
  let result = LeakScanner(redactor: Redactor(values: [])).scrub("\(short) then \(long)", labelPrefix: "cred")
  #expect(!result.text.contains("Zt4Wq"))
  #expect(Set(result.unknown) == [LeakScanner.fingerprint(short), LeakScanner.fingerprint(long)])
}

@Test func piSignInKeysAreFoundInAuthFiles() throws {
  let key = "sk-ant-oat01-Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUiR4oP"
  let mcp = "lin_api_Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUi"
  let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: directory) }
  try Data("{\"anthropic\":{\"type\":\"oauth\",\"access\":\"\(key)\"}}".utf8).write(to: directory.appendingPathComponent("auth.json"))
  try Data("{\"linear\":[{\"token\":\"\(mcp)\"}]}".utf8).write(to: directory.appendingPathComponent("mcp-auth.json"))
  let scanner = LeakScanner(redactor: Redactor(values: []))
  #expect(scanner.piAuthFingerprints(agentDirectory: directory.path) == [LeakScanner.fingerprint(key), LeakScanner.fingerprint(mcp)])
  #expect(!String(decoding: scanner.scrub(Data(key.utf8)), as: UTF8.self).contains(key))
  #expect(scanner.piAuthFingerprints(agentDirectory: directory.path + "/missing").isEmpty)
}

@Test func leakScanSkipsPlaceholderKeys() {
  let scanner = LeakScanner(redactor: Redactor(values: []))
  for text in ["sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "sk-proj-your-key-goes-here-1234567890abcdefgh", "ghp_" + String(repeating: "A", count: 36)] {
    #expect(scanner.scan(Data(text.utf8)).isEmpty, "\(text)")
  }
  let real = "sk-ant-api03-Q7mZr2Kp9Lw4testVx8Nb3Jt6Hc1Fd5Gs0YeUiR4oP"
  #expect(scanner.scan(Data(real.utf8)).unknown == [LeakScanner.fingerprint(real): "sk-ant-"])
}

@Test func leakScanFindsKeysAfterEscapedLineBreaks() {
  let scanner = LeakScanner(redactor: Redactor(values: []))
  let key = "sk-ant-api03-Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUiR4oP"
  for escape in ["\\n", "\\r", "\\t"] {
    let text = "{\"text\":\"key:\(escape)\(key)\"}"
    #expect(scanner.scan(Data(text.utf8)).unknown == [LeakScanner.fingerprint(key): "sk-ant-"], "\(escape)")
    #expect(!String(decoding: scanner.scrub(Data(text.utf8)), as: UTF8.self).contains(key))
  }
  #expect(scanner.scan(Data("{\"text\":\"plainsk-ant-api03-Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5\"}".utf8)).isEmpty)
}

@Test func scanEntryKeepsFirstSeenWhenRegisteredValueBecomesUnknown() {
  let fingerprint = "0123456789ab"
  var before = LeakFindings()
  before.registered = [fingerprint: "router"]
  let first = ScanEntry(mtime: 100, findings: before, previous: nil)
  var after = LeakFindings()
  after.unknown = [fingerprint: "sk-or-v1-"]
  let second = ScanEntry(mtime: 500, findings: after, previous: first)
  #expect(second.seen("key:" + fingerprint) == 100)
  #expect(second.findings.registered == [fingerprint: "router"])
}

@Test func sessionRootsRejectEmptyRelativeAndCoveredFolders() {
  let base = "/Users/u/.pi/agent/sessions"
  #expect(addingSessionRoot("", to: [], defaultRoot: base).isEmpty)
  #expect(addingSessionRoot("relative/dir", to: [""], defaultRoot: base).isEmpty)
  #expect(addingSessionRoot(base + "/--cwd--", to: [], defaultRoot: base).isEmpty)
  #expect(addingSessionRoot("/tmp/s/", to: [""], defaultRoot: base) == ["/tmp/s"])
  #expect(isSessionFile("/a/b.jsonl") && !isSessionFile("/a/.env") && !isSessionFile("/a/b.jsonl.pi-credentials-X"))
}

@Test func nameFindingsAreKeyedByValue() {
  let old = LeakScanner(redactor: Redactor(values: [("router", "first-secret-value-123")]))
  let new = LeakScanner(redactor: Redactor(values: [("router", "second-secret-value-456")]))
  #expect(old.signature != new.signature)
  let before = ScanEntry(mtime: 100, findings: old.scan(Data("first-secret-value-123".utf8)), previous: nil)
  let after = ScanEntry(mtime: 500, findings: new.scan(Data("second-secret-value-456".utf8)), previous: before)
  #expect(after.seen(ScanEntry.nameKey("router", after.findings)) == 500)
  let same = ScanEntry(mtime: 900, findings: old.scan(Data("first-secret-value-123".utf8)), previous: before)
  #expect(same.seen(ScanEntry.nameKey("router", same.findings)) == 100)
  let mixed = new.scan(Data("[cred-scrubbed:router] second-secret-value-456".utf8))
  #expect(mixed.names == ["router"] && mixed.values?["router"] != nil)
  let tied = LeakScanner(redactor: Redactor(values: [("x", "abcdefgh~")]))
  let forms = tied.needles.map { String(decoding: $0.bytes, as: UTF8.self) }.sorted().joined(separator: "\n")
  #expect(tied.scan(Data("abcdefgh~".utf8)).values?["x"] == LeakScanner.fingerprint(forms))
}

@Test func unreadableCredentialsKeepTheirFindings() {
  let key = "sk-ant-api03-Q7mZr2Kp9Lw4Vx8Nb3Jt6Hc1Fd5Gs0YeUiR4oP"
  let text = Data("leaked \(key) here".utf8)
  let readable = LeakScanner(redactor: Redactor(values: [("anthropic", key)]))
  let before = ScanEntry(mtime: 100, findings: readable.scan(text), previous: nil)
  #expect(before.findings.names == ["anthropic"] && before.findings.unknown.isEmpty)
  let unreadable = LeakScanner(redactor: Redactor(values: []))
  let carried = carryingUnavailable(unreadable.scan(text), previous: before, unavailable: ["anthropic"])
  #expect(carried.names == ["anthropic"] && carried.unknown.isEmpty)
  #expect(carried.registered?[LeakScanner.fingerprint(key)] == "anthropic")
  let after = ScanEntry(mtime: 500, findings: carried, previous: before)
  #expect(after.seen(ScanEntry.nameKey("anthropic", after.findings)) == 100)
  #expect(scanSignature(unreadable, unavailable: ["anthropic"]) != scanSignature(unreadable, unavailable: []))
}

let emulatorPath = "/sdk/emulator/qemu/darwin-aarch64/qemu-system-aarch64"
let emulatorPin = ExecutablePin(
  requirement: #"(identifier "qemu-system-aarch64" and certificate leaf[subject.OU] = TEAM) and anchor apple generic"#,
  identifier: "qemu-system-aarch64", team: "TEAM", signer: "Developer ID Application: Google LLC (TEAM)",
  isInjectable: true, localTeams: ["OTHER"])

func typingError(_ credential: Credential, bundleIdentifier: String?, executablePath: String?) -> CredentialError? {
  do {
    _ = try credential.appGrant(
      name: "pin", app: "qemu-system-aarch64", bundleIdentifier: bundleIdentifier, executablePath: executablePath)
    return nil
  } catch let error as CredentialError {
    return error
  } catch {
    return CredentialError("other", "")
  }
}

@Test func processWithoutBundleIdentifierNamesItselfAndTheFix() {
  let credential = Credential(description: "", kind: .password, service: "s", apps: ["com.apple.Terminal"])
  let error = typingError(credential, bundleIdentifier: nil, executablePath: emulatorPath)
  #expect(error?.code == "app-no-bundle-identifier")
  #expect(
    error?.description
      == "'qemu-system-aarch64' (\(emulatorPath)) has no bundle identifier, so no allowed bundle identifier can match it. "
      + "To allow it, ask the user to run: /cred edit pin apps, and add the executable path \(emulatorPath).")
}

@Test func executableGrantMatchesOnlyItsExactPathAndPinnedSignature() throws {
  var credential = Credential(
    description: "", kind: .password, service: "s", apps: ["com.apple.ScreenContinuity", emulatorPath])
  #expect(typingError(credential, bundleIdentifier: nil, executablePath: emulatorPath)?.code == "app-unpinned")
  credential.executablePins = [emulatorPath: emulatorPin]
  let grant = try credential.appGrant(name: "pin", app: "qemu", bundleIdentifier: nil, executablePath: emulatorPath)
  #expect(grant == AppGrant(target: emulatorPath, requirement: emulatorPin.requirement))
  for path in ["/tmp/qemu-system-aarch64", emulatorPath.uppercased(), emulatorPath + "/"] {
    #expect(typingError(credential, bundleIdentifier: nil, executablePath: path)?.code == "app-no-bundle-identifier")
  }
  let bundle = try credential.appGrant(
    name: "pin", app: "iPhone Mirroring", bundleIdentifier: "COM.apple.screencontinuity", executablePath: emulatorPath)
  #expect(bundle.requirement == #"anchor apple generic and identifier "COM.apple.screencontinuity""#)
  #expect((try? Catalog.validateApps(["com.apple.ScreenContinuity", emulatorPath])) != nil)
  for apps in [["sdk/emulator/qemu"], ["/a] → [b"], ["/a,b"], ["/a//b"], ["/a\nb"]] {
    #expect((try? Catalog.validateApps(apps)) == nil)
  }
}

@Test func savingAppsPinsTheResolvedPathOnceAndShowsThePin() throws {
  let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: directory) }
  let binary = directory.appendingPathComponent("qemu-system-aarch64").resolvingSymlinksInPath().path
  let link = directory.appendingPathComponent("qemu").path
  #expect(FileManager.default.createFile(atPath: binary, contents: Data()))
  try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: binary)
  var pinned: [String] = []
  var credential = Credential(description: "test", kind: .password, service: "s")
  let before = credential
  try credential.setApps(["com.apple.ScreenContinuity", link]) { path in
    pinned.append(path)
    return emulatorPin
  }
  #expect(credential.apps == ["com.apple.ScreenContinuity", binary])
  #expect(pinned == [binary])
  let shown =
    "\(binary) (signed as \"qemu-system-aarch64\" by \"Developer ID Application: Google LLC (TEAM)\", team TEAM; "
    + "warning: allows code injection; an agent could read typed text)"
  #expect(credential.appsChange(from: before) == "apps → [com.apple.ScreenContinuity, \(shown)]")
  #expect(credential.summary(isPinInFull: true) == "password, no hosts; \"test\"; types into \(shown)")

  let saved = credential
  try credential.setApps([binary]) { _ in throw CredentialError("repinned", "") }
  #expect(credential.executablePins == saved.executablePins)
  #expect(credential.appsChange(from: saved) == "apps → [\(shown)] (removed com.apple.ScreenContinuity)")

  var unpinned = credential
  unpinned.executablePins = nil
  #expect(credential.appsChange(from: unpinned) == "apps → [\(shown)]")
}

@Test func pinOfATeamThatThisMacCanSignAsWarnsAndStillFitsTouchID() throws {
  let team = "ABCDE12345"
  let pin = ExecutablePin(
    requirement: "", identifier: "qemu-system-aarch64", team: team,
    signer: "Developer ID Application: Google LLC (\(team))", isInjectable: true, localTeams: [team])
  #expect(
    pin.summary
      == "signed as \"qemu-system-aarch64\" by \"Developer ID Application: Google LLC (\(team))\", team \(team); "
      + "warning: this Mac can sign as this team; an agent could have signed it; "
      + "warning: allows code injection; an agent could read typed text")
  #expect(
    pin.shortSummary
      == "team \(team); warning: this Mac can sign as this team; warning: allows code injection")

  let home = "/Users/\(String(repeating: "u", count: 11))"
  let path = "\(home)/Library/Android/sdk/emulator/qemu/darwin-aarch64/qemu-system-aarch64"
  #expect(path.count == 87)
  let description = "Android emulator shared test login"
  var credential = Credential(description: description, kind: .password, service: "s")
  credential.apps = [path]
  credential.executablePins = [path: pin]
  let repositories = (1...11).map { "\(home)/Documents/GitHub/android-app-with-a-long-name-\($0)/.git" }

  for count in [1, 2, 5, 11] {
    var catalog = Catalog()
    catalog.credentials["android-test"] = credential
    let project = try catalog.applyProjectChange(.create(name: "Android")) { _ in }
    for repository in repositories.prefix(count) {
      _ = try catalog.applyProjectChange(.membership(id: project, repository: repository, isAdded: true)) { _ in }
    }
    let scope = Catalog.projectScope(project)

    let change = credential.appsChange(from: Credential(description: "", kind: .password, service: "s")) ?? ""
    var add = ""
    _ = try catalog.authorizeAdd(
      name: "android-test", summary: credential.summary(isPinInFull: false), scope: scope,
      repository: repositories[0]
    ) { add = $0 }
    let grant = try catalog.accessChangeReason(name: "android-test", scope: scope, isGranted: true)
    #expect(change.contains(pin.summary))
    #expect(grant.contains("repositories: \(count)"))
    for dialog in [add, grant] {
      #expect(dialog.contains("(\(pin.shortSummary))") && dialog.contains(project))
    }
    for dialog in ["edit 'android-test': \(change)", grant] {
      #expect(throws: Never.self) { try credential.validateConfirmation(dialog) }
    }
    if count < 11 {
      #expect(throws: Never.self) { try credential.validateConfirmation(add) }
    } else {
      let error = try #require(throws: CredentialError.self) { try credential.validateConfirmation(add) }
      #expect(error.code == "confirmation-too-long" && add.count == 401)
    }
  }

  var catalog = Catalog()
  var verbose = credential
  verbose.description = String(repeating: "d", count: 256)
  catalog.credentials["android-test"] = verbose
  let project = try catalog.applyProjectChange(.create(name: "Android")) { _ in }
  let error = try #require(throws: CredentialError.self) {
    try catalog.accessChangeReason(name: "android-test", scope: Catalog.projectScope(project), isGranted: true)
  }
  #expect(error.code == "confirmation-too-long" && error.description.contains("Shorten what this dialog lists"))

  catalog.groups["long"] = (1...8).map { "github.com/example/repository-with-a-long-name-\($0)" }
  let revoke = try catalog.accessChangeReason(name: "android-test", scope: "long", isGranted: false)
  #expect(revoke.count > touchIDTextLimit)
}

@Test func signingIdentifierWithHiddenOrControlCharactersIsRefused() {
  #expect((try? Catalog.validateSigningIdentifier("qemu-system-aarch64")) != nil)
  #expect((try? Catalog.validateSigningIdentifier("com.example.App_2")) != nil)
  #expect((try? Catalog.validateSigningIdentifier("com.apple.flex++")) != nil)
  for identifier in ["a\u{202E}b", "a\u{200B}b", "a\u{7}b", "a b", ""] {
    #expect((try? Catalog.validateSigningIdentifier(identifier)) == nil)
  }
}
