import Foundation
import Testing

@testable import CredentialsCore
@testable import Helper

@Suite(.serialized) struct EnvTests {
  @Test func envRefusesAFileOutsideAGitWorkTree() async throws {
    let fixture = try Fixture()
    let outside = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      .resolvingSymlinksInPath()
    try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
    defer {
      try? FileManager.default.removeItem(at: fixture.directory)
      try? FileManager.default.removeItem(at: outside)
    }
    let error = try await #require(throws: CredentialError.self) {
      try await fixture.run("env", ["cwd": outside.path, "path": ".env"])
    }
    let path = outside.appendingPathComponent(".env").path
    #expect(error.code == "outside-work-tree" && error.description.hasPrefix("\(path) is not inside a Git work tree"))
    #expect(!FileManager.default.fileExists(atPath: path))
  }
}
