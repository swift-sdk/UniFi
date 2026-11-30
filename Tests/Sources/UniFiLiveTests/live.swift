import Foundation
import Milieu
import UniFi

/// Live DNS policy verification against a real gateway. Mutating: it creates, updates and deletes
/// policies, but only inside a fresh `<random>.unifi-sdk-test.lan` namespace pointing at TEST-NET-1
/// addresses (192.0.2.0/24), and deletes everything it created, also when a step fails.
///
/// Needs UNIFI_GATEWAY and UNIFI_API_KEY; optional UNIFI_SITE_ID and UNIFI_DNS_SERVER
/// (defaults to the gateway host). Run with `sbm test --product t_unifi_live`.
@main
enum UniFiLiveTests {
    enum Failure: Error, CustomStringConvertible {
        case environment(String)
        case check(String)

        var description: String {
            switch self {
            case .environment(let detail): "environment: \(detail)"
            case .check(let detail): "check failed: \(detail)"
            }
        }
    }

    struct Approver: UniFi.MutationApprover {
        func approve(_ review: UniFi.MutationReview) async throws {}
    }

    static func main() async {
        do {
            try await run()
        } catch {
            print("FAIL \(error)")
            exit(1)
        }
    }

    static func run() async throws {
        guard let raw = try? EnvironmentExtractor.value("UNIFI_GATEWAY"), let gateway = URL(string: raw), let host = gateway.host else {
            throw Failure.environment("UNIFI_GATEWAY missing or invalid")
        }
        let resolver = (try? EnvironmentExtractor.value("UNIFI_DNS_SERVER")) ?? host
        let client = try UniFi.Client.environment(gateway: gateway)
        let siteID = try await site(client)
        let read = client.network.site(siteID).dns.policies
        let write = client.mutations(approvedBy: Approver()).site(siteID).dns.policies

        let namespace = "\(UUID().uuidString.lowercased().prefix(8)).unifi-sdk-test.lan"
        print("namespace \(namespace), resolver \(resolver)")

        var created: [UUID] = []
        var failure: (any Error)?
        do {
            try await exercise(namespace: namespace, resolver: resolver, read: read, write: write, created: &created)
        } catch {
            failure = error
        }

        var leftovers: [UUID] = []
        for id in created.reversed() {
            do {
                try await write.delete(id)
            } catch UniFi.Failure.httpStatus(404) {
            } catch {
                leftovers.append(id)
            }
        }
        for id in created where !leftovers.contains(id) {
            do {
                _ = try await read.get(id)
                leftovers.append(id)
            } catch UniFi.Failure.httpStatus(404) {
            }
        }
        if leftovers.isEmpty {
            print("cleanup: \(created.count) temporary polic\(created.count == 1 ? "y" : "ies") deleted and confirmed absent (404)")
        } else {
            print("cleanup INCOMPLETE, remove by hand: \(leftovers.map { $0.uuidString.lowercased() }.joined(separator: ", "))")
        }
        if let failure { throw failure }
        guard leftovers.isEmpty else { throw Failure.check("cleanup") }
        print("PASS UniFi live DNS policies")
    }

    static func exercise(
        namespace: String,
        resolver: String,
        read: UniFi.DNSPoliciesAPI,
        write: UniFi.MutationDNSPolicies,
        created: inout [UUID]
    ) async throws {
        func check(_ condition: Bool, _ detail: String) throws {
            guard condition else { throw Failure.check(detail) }
            print("ok   \(detail)")
        }

        // 1. Create an explicit A record and find it through get, filtered list and the resolver.
        let host = "host.\(namespace)"
        let first = try await write.create(try .init(.a(domain: host, ipv4Address: "192.0.2.10", ttlSeconds: 0)))
        created.append(first.id)
        try check(first.record == .a(domain: host, ipv4Address: "192.0.2.10", ttlSeconds: 0), "create returns the A record")
        try check(try await read.get(first.id).record == first.record, "get returns the created record")
        let listed = try await read.list(filter: "domain.eq('\(host)')")
        try check(listed.data.map(\.id) == [first.id], "filtered list finds exactly the created record")
        try check(await resolves(host, to: "192.0.2.10", via: resolver), "dig \(host) -> 192.0.2.10")

        // 2. Update in place.
        let updated = try await write.update(first.id, to: try .init(.a(domain: host, ipv4Address: "192.0.2.11", ttlSeconds: 60)))
        try check(updated.id == first.id, "update preserves the policy id")
        try check(updated.record == .a(domain: host, ipv4Address: "192.0.2.11", ttlSeconds: 60), "update returns the replacement")
        try check(await resolves(host, to: "192.0.2.11", via: resolver), "dig \(host) -> 192.0.2.11 after update")

        // 3. Wildcard: acceptance by the API, then observed resolver semantics (reported, not asserted).
        let wildcardDomain = "*.\(namespace)"
        let wildcard: UniFi.DNS.Policy
        do {
            wildcard = try await write.create(try .init(.a(domain: wildcardDomain, ipv4Address: "192.0.2.20", ttlSeconds: 0)))
        } catch UniFi.Failure.httpStatus(let status) {
            print("note wildcard \(wildcardDomain) rejected by the API with HTTP \(status)")
            return
        }
        created.append(wildcard.id)
        try check(wildcard.record.domain == wildcardDomain, "API accepts and stores \(wildcardDomain) verbatim")
        _ = await resolves("settle.\(namespace)", to: "192.0.2.20", via: resolver)
        for (name, meaning) in [
            ("one.\(namespace)", "single label under the wildcard"),
            ("two.levels.\(namespace)", "multiple labels under the wildcard"),
            (namespace, "namespace apex"),
            (host, "explicit record beside the wildcard"),
        ] {
            let answer = await dig(name, via: resolver)
            print("obs  \(meaning): \(name) -> \(answer.isEmpty ? "(no answer)" : answer.joined(separator: ","))")
        }
    }

    static func site(_ client: UniFi.Client) async throws -> UUID {
        if let raw = try? EnvironmentExtractor.value("UNIFI_SITE_ID") {
            guard let id = UUID(uuidString: raw) else { throw Failure.environment("UNIFI_SITE_ID is not a UUID") }
            return id
        }
        let sites = try await client.network.sites.list(page: try .init(offset: 0, limit: 200)).data
        guard sites.count == 1 else { throw Failure.environment("\(sites.count) sites; set UNIFI_SITE_ID") }
        return sites[0].id
    }

    /// Polls the resolver for up to ~15 seconds, since the gateway applies policies asynchronously.
    static func resolves(_ name: String, to address: String, via resolver: String) async -> Bool {
        for _ in 0..<15 {
            if await dig(name, via: resolver) == [address] { return true }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
        return false
    }

    static func dig(_ name: String, via resolver: String) async -> [String] {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dig")
        process.arguments = ["+short", "+time=2", "+tries=1", "@\(resolver)", name, "A"]
        process.standardOutput = output
        process.standardError = Pipe()
        do {
            try process.run()
        } catch {
            return []
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter { !$0.hasPrefix(";") }
    }
}
