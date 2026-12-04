import Foundation
import Testing

@testable import CredentialsCore

@Test func legacyCatalogDoesNotEnrollRepositories() throws {
  let original = Catalog(
    credentials: [
      "key": Credential(description: "", kind: .apiKey, service: "fixture", grants: ["work"])
    ],
    groups: ["work": ["example.test/org/*"]])
  var json = try #require(
    JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
  json.removeValue(forKey: "projects")
  let decoded = try JSONDecoder().decode(
    Catalog.self, from: JSONSerialization.data(withJSONObject: json))
  #expect(decoded == original)
  #expect(decoded.projects.isEmpty)
  #expect(
    decoded.isGranted("key", remotes: ["https://example.test/org/app"], repository: "/fixture/.git")
  )
  #expect(!decoded.isGranted("key", remotes: [], repository: "/fixture/.git"))
}

@Test func grantFixListsEachExistingGrantedProjectAndSkipsMissingOnes() throws {
  var catalog = Catalog(
    credentials: ["key": Credential(description: "", kind: .apiKey, service: "fixture")], groups: [:])
  let first = try catalog.applyProjectChange(.create(name: "First")) { _ in }
  let second = try catalog.applyProjectChange(.create(name: "Second")) { _ in }
  catalog.credentials["key"]!.grants = [Catalog.projectScope(first), "project:missing", Catalog.projectScope(second)]
  #expect(
    catalog.grantFix("key", remotes: [], repository: "/fixture/.git")
      == "project \"First\": /project membership add \(first), or project \"Second\": /project membership add \(second), or /cred grant key global")
  catalog.credentials["key"]!.grants = ["project:missing"]
  #expect(
    catalog.grantFix("key", remotes: [], repository: "/fixture/.git")
      == "/cred grant key global, or approve this repository in a project: "
      + "/project list (for an existing project) or /project create <readable name>, "
      + "/project membership add <project-id>, then /cred grant key project:<project-id>")
}

@Test func grantFixNamesTheProjectCommandsWhenNothingMatches() {
  let catalog = Catalog(
    credentials: ["key": Credential(description: "", kind: .apiKey, service: "fixture")],
    groups: ["work": ["example.test/org/*"]])
  #expect(
    catalog.grantFix("key", remotes: [], repository: "/fixture/.git")
      == "/cred grant key global, or approve this repository in a project: "
      + "/project list (for an existing project) or /project create <readable name>, "
      + "/project membership add <project-id>, then /cred grant key project:<project-id>")
  #expect(
    catalog.grantFix("key", remotes: [], repository: nil)
      == "/cred grant key global (this directory has no usable Git repository identity, so a project grant cannot apply)")
  #expect(
    catalog.grantFix("key", remotes: ["https://example.test/org/app"], repository: "/fixture/.git")
      == "/cred grant key work")
  #expect(
    catalog.grantFix("key", remotes: ["https://example.test/org/app"], repository: nil)
      == "/cred grant key work")
}

@Test func projectRenameAndMembershipRemovalPreserveGrantProvenance() throws {
  var catalog = Catalog(
    credentials: [
      "key": Credential(description: "", kind: .apiKey, service: "fixture"),
      "global": Credential(description: "", kind: .apiKey, service: "fixture", grants: ["global"]),
      "group": Credential(description: "", kind: .apiKey, service: "fixture", grants: ["work"]),
    ], groups: ["work": ["example.test/org/*"]])
  let id = try catalog.applyProjectChange(.create(name: "Readable name")) { _ in }
  #expect(UUID(uuidString: id) != nil)
  catalog.credentials["key"]!.grants = [Catalog.projectScope(id)]
  let repository = "/fixture/.git"
  #expect(!catalog.isGranted("key", remotes: [], repository: repository))
  #expect(
    catalog.grantFix("key", remotes: [], repository: repository)
      == "project \"Readable name\": /project membership add \(id), or /cred grant key global")
  #expect(
    catalog.grantFix("key", remotes: ["https://example.test/org/app"], repository: repository)
      == "/cred grant key work")
  #expect(
    catalog.grantFix("key", remotes: [], repository: nil)
      == "/cred grant key global (this directory has no usable Git repository identity, so a project grant cannot apply)")
  _ = try catalog.applyProjectChange(.membership(id: id, repository: repository, isAdded: true)) {
    reason in
    #expect(reason.contains("key"))
    #expect(reason.contains(repository))
  }
  _ = try catalog.applyProjectChange(.rename(id: id, name: "Renamed project")) { _ in }
  #expect(catalog.projects[id]?.name == "Renamed project")
  #expect(catalog.isGranted("key", remotes: [], repository: repository))
  #expect(
    catalog.grantFix("key", remotes: [], repository: repository) == "/cred grant key project:\(id)")
  #expect(catalog.projectID(forScope: Catalog.projectScope(id)) == id)
  #expect(catalog.projectID(forScope: "project:missing") == nil)
  #expect(!catalog.isGranted("key", remotes: ["Renamed project"]))
  let restored = try JSONDecoder().decode(Catalog.self, from: JSONEncoder().encode(catalog))
  #expect(restored.isGranted("key", remotes: [], repository: repository))
  let other = try catalog.applyProjectChange(.create(name: "Other")) { _ in }
  _ = try catalog.applyProjectChange(.membership(id: other, repository: repository, isAdded: true))
  { _ in }
  catalog.credentials["key"]!.grants.append(Catalog.projectScope(other))
  catalog.credentials["global"]!.grants.append(Catalog.projectScope(id))
  catalog.credentials["group"]!.grants.append(Catalog.projectScope(id))
  let grants = catalog.credentials
  _ = try catalog.applyProjectChange(.membership(id: id, repository: repository, isAdded: false)) {
    _ in
  }
  #expect(catalog.isGranted("key", remotes: [], repository: repository))
  _ = try catalog.applyProjectChange(.membership(id: other, repository: repository, isAdded: false))
  { _ in }
  #expect(!catalog.isGranted("key", remotes: [], repository: repository))
  #expect(catalog.isGranted("global", remotes: [], repository: repository))
  #expect(
    catalog.isGranted("group", remotes: ["https://example.test/org/app"], repository: repository))
  #expect(catalog.credentials == grants)
  #expect(try JSONDecoder().decode(Catalog.self, from: JSONEncoder().encode(catalog)) == catalog)
}

@Test func addTimeGrantAcceptsOnlyAProjectThatIncludesTheRepository() throws {
  var catalog = Catalog()
  let member = try catalog.applyProjectChange(.create(name: "Member")) { _ in }
  let other = try catalog.applyProjectChange(.create(name: "Other")) { _ in }
  let repository = "/fixture/.git"
  _ = try catalog.applyProjectChange(.membership(id: member, repository: repository, isAdded: true))
  { _ in }
  _ = try catalog.applyProjectChange(.membership(id: member, repository: "/sibling/.git", isAdded: true))
  { _ in }
  var reasons: [String] = []
  let grants = try catalog.authorizeAdd(
    name: "key", summary: "api-key", scope: Catalog.projectScope(member), repository: repository
  ) { reasons.append($0) }
  #expect(grants == [Catalog.projectScope(member)])
  #expect(
    reasons == [
      "store a new credential 'key': api-key; let agents use it in project \"Member\" (\(member)); repositories: /fixture/.git, /sibling/.git"
    ])
  let refused: [(String, String?)] = [
    (Catalog.projectScope(other), repository), (Catalog.globalScope, repository),
    ("project:missing", repository), (Catalog.projectScope(member), nil),
  ]
  for (scope, candidate) in refused {
    #expect(throws: CredentialError.self) {
      try catalog.authorizeAdd(name: "key", summary: "api-key", scope: scope, repository: candidate) {
        _ in Issue.record("A refused scope must not reach owner authentication.")
      }
    }
  }
}

@Test func deniedProjectMembershipDoesNotChangeCatalog() throws {
  var catalog = Catalog()
  let id = try catalog.applyProjectChange(.create(name: "Project")) { _ in }
  let before = catalog
  #expect(throws: CredentialError("auth-denied", "fixture")) {
    try catalog.applyProjectChange(.membership(id: id, repository: "/fixture/.git", isAdded: true))
    { _ in
      throw CredentialError("auth-denied", "fixture")
    }
  }
  #expect(catalog == before)
  #expect(throws: (any Error).self) {
    try catalog.applyProjectChange(.rename(id: id, name: "spoof\nname")) { _ in
      Issue.record("Invalid names must not reach approval")
    }
  }
  #expect(catalog == before)
}

@Test func worktreesShareMembershipButSeparateRepositoriesDoNot() throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: root) }
  func git(_ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    process.arguments = arguments
    process.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("GIT_") }
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    #expect(process.terminationStatus == 0)
  }
  let main = root.appendingPathComponent("main").path
  let worktree = root.appendingPathComponent("worktree").path
  let separate = root.appendingPathComponent("separate").path
  try git(["init", main])
  try git([
    "-C", main, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit",
    "--allow-empty", "-m", "fixture",
  ])
  try git(["-C", main, "worktree", "add", "--detach", worktree])
  try git(["clone", main, separate])
  let identity = try Repository.identity(at: main)
  #expect(try Repository.identity(at: worktree) == identity)
  #expect(try Repository.identity(at: separate) != identity)
  let link = root.appendingPathComponent("link").path
  try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: worktree)
  #expect(try Repository.identity(at: link) == identity)
  #expect(throws: (any Error).self) { try Repository.identity(at: root.path) }
}
