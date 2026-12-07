import Foundation

public struct Project: Codable, Equatable, Sendable {
  public var name: String
  public var repositories: [String]

  public init(name: String, repositories: [String] = []) {
    self.name = name
    self.repositories = repositories
  }

  public func target(id: String) -> String {
    "project \(name.debugDescription) (\(id)); repositories: \(repositories.isEmpty ? "none" : repositories.joined(separator: ", "))"
  }
}

public enum ProjectChange {
  case create(name: String)
  case rename(id: String, name: String)
  case membership(id: String, repository: String, isAdded: Bool)
}

extension Catalog {
  public static func projectScope(_ id: String) -> String { "project:" + id }

  public func projectID(forScope scope: String) -> String? {
    guard scope.hasPrefix("project:") else { return nil }
    let id = String(scope.dropFirst("project:".count))
    return projects[id] == nil ? nil : id
  }

  public func project(_ id: String) throws -> Project {
    guard let project = projects[id] else {
      throw CredentialError(
        "unknown-project", "No project has identifier '\(id)'. Use /project list.")
    }
    return project
  }

  public func projectIDs(forRepository repository: String?) -> [String] {
    guard let repository else { return [] }
    return projects.keys.sorted().filter { projects[$0]!.repositories.contains(repository) }
  }

  public func accessChangeReason(name: String, scope: String, isGranted: Bool) throws -> String {
    let credential = try credential(name)
    let target: String
    if let id = projectID(forScope: scope), let project = projects[id], credential.executablePins != nil {
      target = "project \(project.name.debugDescription) (\(id)); repositories: \(project.repositories.count)"
    } else if let id = projectID(forScope: scope), let project = projects[id] {
      target = project.target(id: id)
    } else if scope == Self.globalScope {
      target = "every project"
    } else if let patterns = groups[scope] {
      target = "project group '\(scope)' (\(patterns.joined(separator: ", ")))"
    } else {
      throw CredentialError("unknown-scope", "Use 'global', a defined group, or project:<identifier> from /project list.")
    }
    guard isGranted else { return "stop agents using '\(name)' in \(target)" }
    let reason = "let agents use '\(name)' in \(target): \(credential.summary(isPinInFull: false))"
    try credential.validateConfirmation(reason)
    return reason
  }

  public func authorizeAdd(
    name: String, summary: String, scope: String?, repository: String?,
    authenticateOwner: (String) throws -> Void
  ) throws -> [String] {
    var reason = "store a new credential '\(name)': \(summary)"
    if let scope {
      guard let id = projectID(forScope: scope), let project = projects[id], let repository,
        project.repositories.contains(repository)
      else {
        throw CredentialError(
          "invalid-add-scope",
          "A new credential can be granted only to a project that includes this repository. Nothing was stored. Use /cred grant after storing it.")
      }
      let others = project.repositories.count - 1
      reason += "; let agents use it in project \(project.name.debugDescription) (\(id)); repositories: this one"
        + (others > 0 ? " and \(others) more" : "")
    }
    try authenticateOwner(reason)
    return scope.map { [$0] } ?? []
  }

  public mutating func applyProjectChange(
    _ change: ProjectChange, authenticateOwner: (String) throws -> Void
  ) throws -> String {
    let id: String
    var updated: Project
    let reason: String
    switch change {
    case .create(let name):
      id = UUID().uuidString.lowercased()
      updated = Project(name: name)
      reason = "create project \(name.debugDescription) (\(id)); no repositories or grants"
    case .rename(let projectID, let name):
      id = projectID
      updated = try project(id)
      reason =
        "rename project \(updated.name.debugDescription) (\(id)) to \(name.debugDescription); keep membership and grants"
      updated.name = name
    case .membership(let projectID, let repository, let isAdded):
      id = projectID
      updated = try project(id)
      try Self.validatePlain(repository, field: "repository")
      guard repository.hasPrefix("/"), !repository.isEmpty else {
        throw CredentialError("invalid-repository", "Use the canonical Git common-directory path.")
      }
      let granted = credentials.keys.sorted().filter {
        credentials[$0]!.grants.contains(Self.projectScope(id))
      }
      reason =
        "\(isAdded ? "add" : "remove") repository \(repository.debugDescription) \(isAdded ? "to" : "from") project \(updated.name.debugDescription) (\(id)); project credentials: \(granted.isEmpty ? "none" : granted.joined(separator: ", ")); independent grants stay unchanged"
      updated.repositories.removeAll { $0 == repository }
      if isAdded { updated.repositories.append(repository) }
      updated.repositories.sort()
    }
    try Self.validatePlain(updated.name, field: "project-name")
    let name = updated.name.trimmingCharacters(in: .whitespaces)
    guard !name.isEmpty else {
      throw CredentialError("invalid-project-name", "Give the project a readable name.")
    }
    updated.name = name
    try authenticateOwner(reason)
    projects[id] = updated
    return id
  }
}
