import Foundation
import Testing

@testable import CredentialsCore
@testable import Helper

func runGit(_ directory: URL, _ arguments: [String]) throws {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
  process.arguments = ["-C", directory.path] + arguments
  process.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("GIT_") }
  process.standardOutput = FileHandle.nullDevice
  try process.run()
  process.waitUntilExit()
  try #require(process.terminationStatus == 0)
}

func makeOutsideDirectory() throws -> URL {
  let outside = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    .resolvingSymlinksInPath()
  try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
  return outside
}

extension Fixture {
  func addAPIKey() async throws {
    try await run(
      "add",
      [
        "name": "env-test", "value": "fixture-api-key-value", "cwd": directory.path, "kind": "api-key",
        "description": "Env test key", "hosts": ["api.example.com"], "apps": [String](),
        "scope": Catalog.projectScope(project),
      ])
  }

  func env(_ path: String, cwd: URL? = nil) async throws {
    try await run("env", ["cwd": (cwd ?? directory).path, "path": path])
  }

  func envError(_ path: String, cwd: URL? = nil) async throws -> CredentialError {
    try await #require(throws: CredentialError.self) { try await env(path, cwd: cwd) }
  }
}

@Suite(.serialized) struct EnvTests {
  @Test func envRefusesAFileOutsideAGitWorkTree() async throws {
    let fixture = try Fixture()
    let outside = try makeOutsideDirectory()
    defer {
      try? FileManager.default.removeItem(at: fixture.directory)
      try? FileManager.default.removeItem(at: outside)
    }
    let error = try await fixture.envError(".env", cwd: outside)
    let path = outside.appendingPathComponent(".env").path
    #expect(error.code == "outside-work-tree" && error.description.hasPrefix("\(path) is not inside a Git work tree"))
    #expect(!FileManager.default.fileExists(atPath: path))
  }

  @Test func envWritesAnIgnoredFileInAWorkTree() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try Data(".env\n".utf8).write(to: fixture.directory.appendingPathComponent(".gitignore"))
    try await fixture.addAPIKey()
    try await fixture.env(".env")
    let contents = try String(contentsOf: fixture.directory.appendingPathComponent(".env"), encoding: .utf8)
    #expect(contents.contains("=fixture-api-key-value"))
  }

  @Test func envRefusesAFileThatGitDoesNotIgnore() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try await fixture.addAPIKey()
    let error = try await fixture.envError(".env")
    #expect(error.code == "not-ignored")
    #expect(!FileManager.default.fileExists(atPath: fixture.directory.appendingPathComponent(".env").path))
  }

  @Test func envRefusesAFileThatGitTracks() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try Data(".env\n".utf8).write(to: fixture.directory.appendingPathComponent(".gitignore"))
    try Data("TRACKED=1\n".utf8).write(to: fixture.directory.appendingPathComponent(".env"))
    try runGit(fixture.directory, ["add", "-f", ".env"])
    try await fixture.addAPIKey()
    let error = try await fixture.envError(".env")
    #expect(error.code == "tracked")
  }

  @Test func envIgnoresGitDirFromTheEnvironment() async throws {
    let fixture = try Fixture()
    let outside = try makeOutsideDirectory()
    let previous = getenv("GIT_DIR").map { String(cString: $0) }
    defer {
      if let previous { setenv("GIT_DIR", previous, 1) } else { unsetenv("GIT_DIR") }
      try? FileManager.default.removeItem(at: fixture.directory)
      try? FileManager.default.removeItem(at: outside)
    }
    try Data(".env\n".utf8).write(to: fixture.directory.appendingPathComponent(".git/info/exclude"))
    try await fixture.addAPIKey()
    setenv("GIT_DIR", fixture.directory.appendingPathComponent(".git").path, 1)
    let error = try await fixture.envError(".env", cwd: outside)
    #expect(error.code == "outside-work-tree")
    #expect(!FileManager.default.fileExists(atPath: outside.appendingPathComponent(".env").path))
  }

  @Test func envRefusesAFileInsideTheGitFolder() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    try await fixture.addAPIKey()
    let error = try await fixture.envError(".git/.env")
    #expect(error.code == "outside-work-tree")
    #expect(!FileManager.default.fileExists(atPath: fixture.directory.appendingPathComponent(".git/.env").path))
  }

  @Test func envNamesAMissingFolder() async throws {
    let fixture = try Fixture()
    defer { try? FileManager.default.removeItem(at: fixture.directory) }
    let error = try await fixture.envError("sub/missing/.env")
    #expect(error.code == "missing-directory")
  }

  @Test func envRefusesASymlinkedFolderOutsideTheWorkingDirectory() async throws {
    let fixture = try Fixture()
    let outside = try makeOutsideDirectory()
    defer {
      try? FileManager.default.removeItem(at: fixture.directory)
      try? FileManager.default.removeItem(at: outside)
    }
    try FileManager.default.createSymbolicLink(
      at: fixture.directory.appendingPathComponent("link"), withDestinationURL: outside)
    let error = try await fixture.envError("link/.env")
    #expect(error.code == "invalid-path")
    #expect(!FileManager.default.fileExists(atPath: outside.appendingPathComponent(".env").path))
  }
}
