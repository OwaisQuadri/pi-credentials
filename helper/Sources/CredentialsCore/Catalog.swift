import Foundation

public struct CredentialError: Error, CustomStringConvertible, Equatable {
  public let code: String
  public let description: String

  public init(_ code: String, _ description: String) {
    self.code = code
    self.description = description
  }
}

public enum Kind: String, Codable, CaseIterable, Sendable {
  case apiKey = "api-key"
  case password
  case appPassword = "app-password"
  case passcode
}

public struct Credential: Codable, Equatable, Sendable {
  public var description: String
  public var kind: Kind
  public var service: String
  public var account: String?
  public var hosts: [String]
  public var apps: [String]
  public var executablePins: [String: ExecutablePin]?
  public var rotation: String?
  public var grants: [String]
  public var env: String?
  public var rotatedAt: Double?

  public static func defaultEnvName(_ name: String) -> String {
    let upper = name.uppercased().map { $0.isLetter || $0.isNumber ? $0 : "_" }
    let text = String(upper)
    return text.first?.isNumber == true ? "_" + text : text
  }

  public init(
    description: String, kind: Kind, service: String, account: String? = nil,
    hosts: [String] = [], apps: [String] = [], rotation: String? = nil, grants: [String] = []
  ) {
    self.description = description
    self.kind = kind
    self.service = service
    self.account = account
    self.hosts = hosts
    self.apps = apps
    self.rotation = rotation
    self.grants = grants
  }

  public func appGrant(name: String, app: String, bundleIdentifier: String?, executablePath: String?) throws
    -> AppGrant
  {
    guard !apps.isEmpty else {
      throw CredentialError(
        "apps-required", "Typing needs an allowed-apps list. Ask the user to run: /cred edit \(name) and set apps.")
    }
    guard let bundleIdentifier, !bundleIdentifier.isEmpty else {
      if let executablePath, apps.contains(executablePath) {
        guard let pin = executablePins?[executablePath] else {
          throw CredentialError(
            "app-unpinned",
            "'\(executablePath)' has no pinned code signature. Ask the user to run: /cred edit \(name) apps, and save the apps again.")
        }
        return AppGrant(target: executablePath, requirement: pin.requirement)
      }
      guard let executablePath else {
        throw CredentialError(
          "app-no-bundle-identifier", "'\(app)' has no bundle identifier and no executable path, so no allowed app can match it.")
      }
      throw CredentialError(
        "app-no-bundle-identifier",
        "'\(app)' (\(executablePath)) has no bundle identifier, so no allowed bundle identifier can match it. "
          + "To allow it, ask the user to run: /cred edit \(name) apps, and add the executable path \(executablePath).")
    }
    guard apps.contains(where: { $0.caseInsensitiveCompare(bundleIdentifier) == .orderedSame }) else {
      throw CredentialError(
        "app-not-allowed", "'\(bundleIdentifier)' is not in the allowed apps: \(apps.joined(separator: ", ")).")
    }
    return AppGrant(
      target: bundleIdentifier, requirement: "anchor apple generic and identifier \(bundleIdentifier.debugDescription)")
  }

  public mutating func setApps(_ entries: [String], pin: (String) throws -> ExecutablePin) throws {
    try Catalog.validateApps(entries)
    let resolved = entries.map { $0.hasPrefix("/") ? URL(fileURLWithPath: $0).resolvingSymlinksInPath().path : $0 }
    try Catalog.validateApps(resolved)
    var pins: [String: ExecutablePin] = [:]
    for path in resolved where path.hasPrefix("/") {
      pins[path] = try executablePins?[path] ?? pin(path)
    }
    apps = resolved
    executablePins = pins.isEmpty ? nil : pins
  }

  public func summary(isPinInFull: Bool) -> String {
    let hostText = hosts.isEmpty ? "any host" : hosts.joined(separator: ", ")
    let rotationText = rotation.map { "; rotation link \($0)" } ?? ""
    let pinText = apps.filter { executablePins?[$0] != nil }
      .map { "; types into \(appEntry($0, isPinInFull: isPinInFull))" }.joined()
    return "\(kind.rawValue), \(kind == .apiKey ? hostText : "no hosts"); "
      + "\(description.debugDescription)\(rotationText)\(pinText)"
  }

  public func appsChange(from before: Credential) -> String? {
    guard before.apps != apps || before.executablePins != executablePins else { return nil }
    let removed = before.apps.filter { !apps.contains($0) }
    return "apps → [\(apps.map { appEntry($0, isPinInFull: true) }.joined(separator: ", "))]"
      + (removed.isEmpty ? "" : " (removed \(removed.joined(separator: ", ")))")
  }

  func appEntry(_ app: String, isPinInFull: Bool) -> String {
    guard let pin = executablePins?[app] else { return app }
    return "\(app) (\(isPinInFull ? pin.summary : pin.shortSummary))"
  }

  public func validateConfirmation(_ reason: String) throws {
    guard executablePins == nil || reason.count <= touchIDTextLimit else {
      throw CredentialError(
        "confirmation-too-long",
        "The confirmation has \(reason.count) characters, but Touch ID can show only \(touchIDTextLimit). "
          + "Shorten the credential description or the project name, or allow fewer or shorter executable paths. Nothing changed.")
    }
  }
}

public struct ExecutablePin: Codable, Equatable, Sendable {
  public var requirement: String
  public var identifier: String
  public var team: String?
  public var signer: String?
  public var isInjectable: Bool
  public var isTeamOnThisMac: Bool?

  public init(
    requirement: String, identifier: String, team: String?, signer: String?, isInjectable: Bool,
    localTeams: Set<String>
  ) {
    self.requirement = requirement
    self.identifier = identifier
    self.team = team
    self.signer = signer
    self.isInjectable = isInjectable
    isTeamOnThisMac = team.map(localTeams.contains) ?? false
  }

  public var summary: String {
    "signed as \(identifier.debugDescription)\(signer.map { " by \($0.debugDescription)" } ?? ""), "
      + (team.map { "team \($0)" } ?? "Apple")
      + (isTeamOnThisMac == true ? "; warning: this Mac can sign as this team; an agent could have signed it" : "")
      + (isInjectable ? "; warning: allows code injection; an agent could read typed text" : "")
  }

  public var shortSummary: String {
    (team.map { "team \($0)" } ?? "Apple")
      + (isTeamOnThisMac == true ? "; warning: this Mac can sign as this team" : "")
      + (isInjectable ? "; warning: allows code injection" : "")
  }
}

public let touchIDTextLimit = 400

public struct AppGrant: Equatable, Sendable {
  public let target: String
  public let requirement: String
}

public struct Catalog: Codable, Equatable, Sendable {
  public static let globalScope = "global"

  public var credentials: [String: Credential] = [:]
  public var groups: [String: [String]] = [:]
  public var dismissed: [String: Double]?
  public var projects: [String: Project] = [:]

  public init(
    credentials: [String: Credential] = [:], groups: [String: [String]] = [:],
    projects: [String: Project] = [:]
  ) {
    self.credentials = credentials
    self.groups = groups
    self.projects = projects
  }

  enum CodingKeys: String, CodingKey {
    case credentials, groups, dismissed, projects
  }

  public init(from decoder: Decoder) throws {
    let values = try decoder.container(keyedBy: CodingKeys.self)
    credentials = try values.decode([String: Credential].self, forKey: .credentials)
    groups = try values.decode([String: [String]].self, forKey: .groups)
    dismissed = try values.decodeIfPresent([String: Double].self, forKey: .dismissed)
    projects = try values.decodeIfPresent([String: Project].self, forKey: .projects) ?? [:]
  }

  public static func validateName(_ name: String) throws {
    let isValid =
      !name.isEmpty && name.count <= 64 && name != "all"
      && !LeakScanner.keyFormats.contains(where: { $0.prefix == name })
      && !LeakScanner.isFingerprint(name.lowercased())
      && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-_.".contains($0)) }
    guard isValid else {
      throw CredentialError("invalid-name", "Use 1 to 64 letters, digits, '-', '_', or '.', other than 'all', a key format, or a 12-character fingerprint.")
    }
  }

  public static let listLimit = 16

  static func validate(_ items: [String], field: String, pattern: String, length: Int) throws {
    guard items.count <= listLimit else {
      throw CredentialError("invalid-\(field)", "Use at most \(listLimit) \(field).")
    }
    for item in items {
      let isValid =
        item.count <= length && item.range(of: "\\A(?:" + pattern + ")\\z", options: .regularExpression) != nil
      guard isValid else {
        throw CredentialError("invalid-\(field)", "'\(item.prefix(64))' is not a valid entry for \(field).")
      }
    }
  }

  public static func validateHosts(_ hosts: [String]) throws {
    try validate(hosts, field: "hosts", pattern: #"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*"#, length: 253)
  }

  public static func validateApps(_ apps: [String]) throws {
    try validate(
      apps, field: "apps", pattern: #"[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}|(/[A-Za-z0-9 ._+@-]+)+"#, length: 1024)
  }

  public static func validatePatterns(_ patterns: [String]) throws {
    try validate(patterns, field: "patterns", pattern: #"[a-z0-9._~:/*-]+"#, length: 256)
  }

  public static func validateEnvName(_ name: String) throws {
    try validate([name], field: "env", pattern: #"[A-Z_][A-Z0-9_]*"#, length: 64)
  }

  public static func validateSigningIdentifier(_ identifier: String) throws {
    try validate([identifier], field: "signing-identifier", pattern: #"[A-Za-z0-9._+-]+"#, length: 256)
  }

  public static func validatePlain(_ text: String, field: String) throws {
    guard text.unicodeScalars.count <= 256, !text.unicodeScalars.contains(where: {
        CharacterSet.controlCharacters.union(.newlines).contains($0)
      })
    else {
      throw CredentialError("invalid-\(field)", "Use up to 256 characters without control characters for \(field).")
    }
  }

  public func credential(_ name: String) throws -> Credential {
    guard let credential = credentials[name] else {
      throw CredentialError("unknown-credential", "No registered credential is named '\(name)'.")
    }
    return credential
  }

  public func groups(forRemotes remotes: [String]) -> [String] {
    let normalized = remotes.compactMap(Self.normalizeRemote)
    return groups.keys.sorted().filter { group in
      groups[group, default: []].contains { pattern in
        normalized.contains { Self.isMatch(pattern: pattern.lowercased(), remote: $0) }
      }
    }
  }

  public func isGranted(_ name: String, remotes: [String], repository: String? = nil) -> Bool {
    guard let credential = credentials[name] else { return false }
    if credential.grants.contains(Self.globalScope) { return true }
    let scopes = Set(groups(forRemotes: remotes) + projectIDs(forRepository: repository).map(Self.projectScope))
    return credential.grants.contains { scopes.contains($0) }
  }

  public func grantFix(_ name: String, remotes: [String], repository: String? = nil) -> String {
    if let project = projectIDs(forRepository: repository).first {
      return "/cred grant \(name) \(Self.projectScope(project))"
    }
    if let group = groups(forRemotes: remotes).first {
      return "/cred grant \(name) \(group)"
    }
    guard repository != nil else {
      return "/cred grant \(name) global (this directory has no usable Git repository identity, so a project grant cannot apply)"
    }
    let additions = (credentials[name]?.grants ?? []).compactMap(projectID(forScope:)).compactMap { id in
      projects[id].map { "project \($0.name.debugDescription): /project membership add \(id)" }
    }
    if !additions.isEmpty {
      return (additions + ["/cred grant \(name) global"]).joined(separator: ", or ")
    }
    return "/cred grant \(name) global, or approve this repository in a project: "
      + "/project list (for an existing project) or /project create <readable name>, "
      + "/project membership add <project-id>, then /cred grant \(name) project:<project-id>"
  }

  public static func normalizeRemote(_ remote: String) -> String? {
    var text = remote.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !text.isEmpty else { return nil }
    if let range = text.range(of: "://") {
      text = String(text[range.upperBound...])
      if let at = text.firstIndex(of: "@"), at < (text.firstIndex(of: "/") ?? text.endIndex) {
        text = String(text[text.index(after: at)...])
      }
    } else if let at = text.firstIndex(of: "@"), let colon = text.firstIndex(of: ":"), at < colon {
      text = String(text[text.index(after: at)..<colon]) + "/" + text[text.index(after: colon)...]
    }
    if text.hasSuffix(".git") { text.removeLast(4) }
    while text.hasSuffix("/") { text.removeLast() }
    return text
  }

  static func isMatch(pattern: String, remote: String) -> Bool {
    let patternParts = pattern.split(separator: "/", omittingEmptySubsequences: false)
    let remoteParts = remote.split(separator: "/", omittingEmptySubsequences: false)
    guard patternParts.count == remoteParts.count else { return false }
    return zip(patternParts, remoteParts).allSatisfy { $0 == "*" || $0 == $1 }
  }
}
