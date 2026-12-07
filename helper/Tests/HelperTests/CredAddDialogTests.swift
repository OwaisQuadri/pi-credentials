import Foundation
import Security
import Testing

@testable import CredentialsCore
@testable import Helper

struct ItemKey: Hashable {
  var service: String
  var account: String
}

final class FakeKeychain: @unchecked Sendable {
  private let lock = NSLock()
  private var items: [ItemKey: Data] = [:]
  private var shownDialogs: [String] = []

  var dialogs: [String] { lock.withLock { shownDialogs } }

  func value(service: String, account: String) -> Data? {
    lock.withLock { items[ItemKey(service: service, account: account)] }
  }

  var calls: KeychainCalls {
    KeychainCalls(
      copyMatching: { [self] query, result in copyMatching(query, result) },
      add: { [self] query, _ in add(query) },
      update: { [self] query, changes in update(query, changes) },
      delete: { [self] query in delete(query) },
      authenticateOwner: { [self] reason in lock.withLock { shownDialogs.append(reason) } })
  }

  private func fields(_ query: CFDictionary) -> [String: Any] {
    (query as NSDictionary) as? [String: Any] ?? [:]
  }

  private func matches(_ query: [String: Any]) -> [ItemKey] {
    let service = query[kSecAttrService as String] as? String
    let account = query[kSecAttrAccount as String] as? String
    return items.keys.filter { $0.service == service && (account == nil || $0.account == account) }
      .sorted { $0.account < $1.account }
  }

  private func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    lock.withLock {
      let query = fields(query)
      let keys = matches(query)
      guard let first = keys.first else { return errSecItemNotFound }
      let attributes = keys.map { [kSecAttrService as String: $0.service, kSecAttrAccount as String: $0.account] }
      if query[kSecReturnData as String] as? Bool == true {
        result?.pointee = items[first] as CFData?
      } else if query[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String {
        result?.pointee = attributes as CFArray
      } else {
        result?.pointee = attributes[0] as CFDictionary
      }
      return errSecSuccess
    }
  }

  private func add(_ query: CFDictionary) -> OSStatus {
    lock.withLock {
      let query = fields(query)
      guard let service = query[kSecAttrService as String] as? String,
        let account = query[kSecAttrAccount as String] as? String,
        let data = query[kSecValueData as String] as? Data
      else { return errSecParam }
      let key = ItemKey(service: service, account: account)
      guard items[key] == nil else { return errSecDuplicateItem }
      items[key] = data
      return errSecSuccess
    }
  }

  private func update(_ query: CFDictionary, _ changes: CFDictionary) -> OSStatus {
    lock.withLock {
      let keys = matches(fields(query))
      guard !keys.isEmpty, let data = fields(changes)[kSecValueData as String] as? Data else {
        return errSecItemNotFound
      }
      for key in keys { items[key] = data }
      return errSecSuccess
    }
  }

  private func delete(_ query: CFDictionary) -> OSStatus {
    lock.withLock {
      let keys = matches(fields(query))
      guard !keys.isEmpty else { return errSecItemNotFound }
      for key in keys { items[key] = nil }
      return errSecSuccess
    }
  }
}

let team = "ABCDE12345"
let emulatorPath = "/Users/exampleuser/Library/Android/sdk/emulator/qemu/darwin-aarch64/qemu-system-aarch64"
let emulatorPin = ExecutablePin(
  requirement: "(identifier \"qemu-system-aarch64\" and certificate leaf[subject.OU] = \(team)) and anchor apple generic",
  identifier: "qemu-system-aarch64", team: team, signer: "Developer ID Application: Google LLC (\(team))",
  isInjectable: true, localTeams: [team])
let credentialName = "android-test"
let refusal =
  "The confirmation has 401 characters, but Touch ID can show only 400. Shorten what this dialog lists, "
  + "such as the description, rotation link, names or executable paths. Nothing changed."

struct Fixture {
  let keychain = FakeKeychain()
  let directory: URL
  let project: String

  init(credentials: [String: Credential] = [:]) throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      .resolvingSymlinksInPath()
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    do {
      let git = Process()
      git.executableURL = URL(fileURLWithPath: "/usr/bin/git")
      git.arguments = ["init", "-q", directory.path]
      git.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("GIT_") }
      try git.run()
      git.waitUntilExit()
      var catalog = Catalog(credentials: credentials)
      let project = try catalog.applyProjectChange(.create(name: "Android")) { _ in }
      for repository in [try Repository.identity(at: directory.path), "/Users/exampleuser/Documents/GitHub/android-app/.git"] {
        _ = try catalog.applyProjectChange(.membership(id: project, repository: repository, isAdded: true)) { _ in }
      }
      self.project = project
      try Keychain.$calls.withValue(keychain.calls) { try Keychain.saveCatalog(catalog) }
    } catch {
      try? FileManager.default.removeItem(at: directory)
      throw error
    }
  }

  func run(_ command: String, _ request: [String: Any]) async throws {
    let previousAgentDirectory = getenv("PI_CODING_AGENT_DIR").map { String(cString: $0) }
    setenv("PI_CODING_AGENT_DIR", directory.appendingPathComponent("agent").path, 1)
    defer {
      if let previousAgentDirectory {
        setenv("PI_CODING_AGENT_DIR", previousAgentDirectory, 1)
      } else {
        unsetenv("PI_CODING_AGENT_DIR")
      }
    }
    let input = try JSONDecoder().decode(Input.self, from: JSONSerialization.data(withJSONObject: request))
    try await Keychain.$calls.withValue(keychain.calls) {
      try await Signing.$pin.withValue({ _ in emulatorPin }) {
        try await Helper.run(command, input)
      }
    }
  }

  func add(description: String) async throws {
    try await run(
      "add",
      [
        "name": credentialName, "value": "fixture-password", "cwd": directory.path, "kind": "password",
        "description": description, "hosts": [String](), "apps": [emulatorPath],
        "scope": Catalog.projectScope(project),
      ])
  }

  func catalog() throws -> Catalog {
    try Keychain.$calls.withValue(keychain.calls) { try Keychain.loadCatalog() }
  }

  func show(_ label: String) throws -> String {
    let dialog = try #require(keychain.dialogs.last)
    print("\(label) (\(dialog.count) of \(touchIDTextLimit) characters):\n\(dialog)\n")
    return dialog
  }
}

@Suite(.serialized) struct CredAddDialogTests {
  @Test(arguments: [("Test login", 376), ("Android emulator shared test login", 400)])
  func addShowsTheTeamAndWarningsOfAnEmulatorWithinTouchID(description: String, length: Int) async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try await fixture.add(description: description)
    let dialog = try fixture.show("/cred add, \(description.count)-character description")
    #expect(
      dialog
        == "store a new credential '\(credentialName)': password, no hosts; \"\(description)\"; types into \(emulatorPath) "
        + "(team \(team); warning: this Mac can sign as this team; warning: allows code injection); "
        + "let agents use it in project \"Android\" (\(fixture.project)); repositories: this one and 1 more")
    #expect(dialog.count == length && dialog.count <= touchIDTextLimit)
    #expect(fixture.keychain.value(service: "pi-credentials/\(credentialName)", account: credentialName) != nil)
    #expect(try fixture.catalog().credentials[credentialName]?.executablePins == [emulatorPath: emulatorPin])
  }

  @Test func addRefusesADescriptionThatPushesTheDialogPastTouchID() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    let error = try await #require(throws: CredentialError.self) {
      try await fixture.add(description: "Android emulator shared test logins")
    }
    print("/cred add, 35-character description, refused:\n\(error.description)\n")
    #expect(error.code == "confirmation-too-long" && error.description == refusal)
    #expect(fixture.keychain.dialogs.isEmpty)
    #expect(fixture.keychain.value(service: "pi-credentials/\(credentialName)", account: credentialName) == nil)
    #expect(try fixture.catalog().credentials[credentialName] == nil)
  }

  @Test func editShowsTheFullSigningDescription() async throws {
    var credential = Credential(
      description: "Android emulator shared test login", kind: .password, service: "pi-credentials/\(credentialName)")
    credential.account = credentialName
    let fixture = try Fixture(credentials: [credentialName: credential])
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try await fixture.run("edit", ["name": credentialName, "apps": [emulatorPath]])
    let dialog = try fixture.show("/cred edit apps")
    #expect(
      dialog
        == "edit '\(credentialName)': apps → [\(emulatorPath) (signed as \"qemu-system-aarch64\" by "
        + "\"Developer ID Application: Google LLC (\(team))\", team \(team); "
        + "warning: this Mac can sign as this team; an agent could have signed it; "
        + "warning: allows code injection; an agent could read typed text)]")
    #expect(dialog.count <= touchIDTextLimit)
  }
}
