import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Milieu
import UniFi
import UniFiPlanning

private enum DNSPlanningFailure: Error {
    case assertion(line: Int)
    case mockExhausted
}

private struct DNSPlanningCredentials: CredentialProvider {
    func resolve(_ reference: CredentialReference) async throws -> CredentialMaterial {
        CredentialMaterial(Data("fixture-only-api-key".utf8))
    }
}

private actor DNSPlanningTransport: UniFi.Transport {
    private let replies: [UniFi.HTTPResult]
    private var sent: [URLRequest] = []

    init(_ replies: [UniFi.HTTPResult]) { self.replies = replies }

    func send(_ request: URLRequest) async throws -> UniFi.HTTPResult {
        guard sent.count < replies.count else { throw DNSPlanningFailure.mockExhausted }
        let next = replies[sent.count]
        sent.append(request)
        return next
    }

    func requests() -> [URLRequest] { sent }
}

private struct AllowAll: UniFi.MutationApprover {
    func approve(_ review: UniFi.MutationReview) async throws {}
}

struct DNSPlanningTests {
    static func run() async throws {
        func check(_ condition: Bool, line: Int = #line) throws {
            if !condition { throw DNSPlanningFailure.assertion(line: line) }
        }
        func json(_ id: Int, _ domain: String, _ address: String, enabled: Bool = true, ttl: Int = 0) -> String {
            #"{"id":"00000000-0000-0000-0000-"# + String(format: "%012d", id)
                + #"","enabled":\#(enabled),"metadata":{"origin":"USER_DEFINED"},"type":"A_RECORD","domain":""#
                + domain + #"","ipv4Address":""# + address + #"","ttlSeconds":\#(ttl)}"#
        }
        func decode(_ raw: String) throws -> UniFi.DNS.Policy {
            try JSONDecoder().decode(UniFi.DNS.Policy.self, from: Data(raw.utf8))
        }
        func page(_ entries: [String]) -> String {
            #"{"data":["# + entries.joined(separator: ",") + #"],"count":\#(entries.count),"offset":0,"limit":200,"totalCount":\#(entries.count)}"#
        }
        func a(_ domain: String, _ address: String) throws -> UniFi.DNS.Draft {
            try .init(.a(domain: domain, ipv4Address: address, ttlSeconds: 0))
        }

        // Route validation: distinct, non-nested, wildcard-free zones and an IPv4 target.
        for (zones, address) in [
            ([String](), "192.0.2.1"),
            (["example.lan", "example.lan"], "192.0.2.1"),
            (["example.lan", "sub.example.lan"], "192.0.2.1"),
            (["*.example.lan"], "192.0.2.1"),
            (["lan"], "192.0.2.1"),
            (["example.lan"], "192.0.2.256"),
            (["example.lan"], "cafe::babe"),
            (["example.lan"], ""),
        ] {
            do {
                _ = try UniFiPlanning.DNSRoute(zones: zones, address: address)
                throw DNSPlanningFailure.assertion(line: #line)
            } catch UniFiPlanning.Failure.invalid_change {}
        }

        let route = try UniFiPlanning.DNSRoute(
            zones: ["Example.lan", "other.lan"],
            address: "192.0.2.69",
            keep: ["pinned.example.lan"]
        )
        let apex = try decode(json(1, "example.lan", "192.0.2.12"))
        let sub = try decode(json(2, "app.example.lan", "192.0.2.12"))
        let off = try decode(json(3, "old.example.lan", "192.0.2.12", enabled: false))
        let pinned = try decode(json(4, "pinned.example.lan", "192.0.2.99"))
        let otherApex = try decode(json(5, "other.lan", "192.0.2.69"))
        let otherWildcard = try decode(json(6, "*.other.lan", "192.0.2.69"))
        let duplicate = try decode(json(7, "*.other.lan", "192.0.2.12"))
        let router = try decode(json(8, "router.lan", "192.0.2.1"))
        let lookalike = try decode(json(9, "notexample.lan", "192.0.2.12"))
        let text = try decode(#"{"id":"00000000-0000-0000-0000-000000000010","enabled":true,"metadata":{"origin":"USER_DEFINED"},"type":"TXT_RECORD","domain":"example.lan","text":"note"}"#)
        let current = [router, apex, sub, off, pinned, otherApex, otherWildcard, duplicate, lookalike, text]

        let plan = try UniFiPlanning.DNSPlan.prepare(route, current: current)
        let expected: [UniFiPlanning.DNSPlan.Step] = [
            .create(try a("*.example.lan", "192.0.2.69")),
            .update(apex, to: try a("example.lan", "192.0.2.69")),
            .delete(duplicate),
            .delete(sub),
            .delete(off),
            .unchanged(otherWildcard),
            .kept(text),
            .unchanged(otherApex),
            .kept(pinned),
        ]
        try check(Set(plan.steps.map { "\($0)" }) == Set(expected.map { "\($0)" }))
        try check(plan.steps.count == expected.count)
        // Policies outside the zones never appear, including names that merely end in the zone text.
        try check(!plan.steps.contains { [router.id, lookalike.id].contains(stepID($0)) })
        // Establishing steps precede deletes; non-mutating steps come last.
        let kinds = plan.steps.map { step -> Int in
            switch step {
            case .create, .update: 0
            case .delete: 1
            case .unchanged, .kept: 2
            }
        }
        try check(kinds == kinds.sorted())
        try check(plan.mutations.count == 5)

        // Competing record types inside a zone stop planning unless kept.
        let cname = try decode(#"{"id":"00000000-0000-0000-0000-000000000011","enabled":true,"metadata":{"origin":"USER_DEFINED"},"type":"CNAME_RECORD","domain":"www.example.lan","targetDomain":"elsewhere.lan","ttlSeconds":0}"#)
        do {
            _ = try UniFiPlanning.DNSPlan.prepare(route, current: current + [cname])
            throw DNSPlanningFailure.assertion(line: #line)
        } catch UniFiPlanning.DNSPlan.Conflict.competing(let policy) {
            try check(policy == cname)
        }
        let keeping = try UniFiPlanning.DNSRoute(zones: ["example.lan"], address: "192.0.2.69", keep: ["www.example.lan"])
        try check(try UniFiPlanning.DNSPlan.prepare(keeping, current: [cname]).steps.contains(.kept(cname)))

        // Writer: create, recheck and delete, then a full re-read that must plan no further changes.
        let small = try UniFiPlanning.DNSRoute(zones: ["example.lan"], address: "192.0.2.69")
        let settledApex = try decode(json(1, "example.lan", "192.0.2.69"))
        let wildcard = json(12, "*.example.lan", "192.0.2.69")
        let smallPlan = try UniFiPlanning.DNSPlan.prepare(small, current: [settledApex, sub, router])
        try check(smallPlan.mutations == [.create(try a("*.example.lan", "192.0.2.69")), .delete(sub)])
        guard
            let siteID = UUID(uuidString: "00000000-0000-0000-0000-000000000001"),
            let gateway = URL(string: "https://controller.example:8443")
        else {
            throw DNSPlanningFailure.assertion(line: #line)
        }
        func reply(_ status: Int, _ body: String) -> UniFi.HTTPResult {
            UniFi.HTTPResult(status: status, body: Data(body.utf8))
        }
        let transport = DNSPlanningTransport([
            reply(201, wildcard),
            reply(200, json(2, "app.example.lan", "192.0.2.12")),
            reply(200, json(2, "app.example.lan", "192.0.2.12")),
            reply(200, ""),
            reply(200, page([json(1, "example.lan", "192.0.2.69"), wildcard, json(8, "router.lan", "192.0.2.1")])),
        ])
        let client = try UniFi.Client(gateway: gateway, credentials: DNSPlanningCredentials(), transport: transport)
        let writer = UniFiPlanning.DNSWriter(client: client, approvedBy: AllowAll())
        let after = try await writer.apply(smallPlan, site_id: siteID)
        try check(after.mutations.isEmpty)
        try check((await transport.requests()).map { $0.httpMethod ?? "" } == ["POST", "GET", "GET", "DELETE", "GET"])

        // A target that changed since planning stops the run and reports what was already applied.
        let stale = DNSPlanningTransport([
            reply(201, wildcard),
            reply(200, json(2, "app.example.lan", "192.0.2.55")),
        ])
        let staleWriter = UniFiPlanning.DNSWriter(
            client: try UniFi.Client(gateway: gateway, credentials: DNSPlanningCredentials(), transport: stale),
            approvedBy: AllowAll()
        )
        do {
            try await staleWriter.apply(smallPlan, site_id: siteID)
            throw DNSPlanningFailure.assertion(line: #line)
        } catch let partial as UniFiPlanning.DNSPartialApply {
            try check(partial.applied.count == 1 && partial.failed == .delete(sub))
            try check((partial.underlying as? UniFiPlanning.Failure) == .stale_snapshot)
        }
        try check((await stale.requests()).count == 2)

        // The settled table plans nothing.
        let settled = try UniFiPlanning.DNSPlan.prepare(small, current: [settledApex, try decode(wildcard), router])
        try check(settled.mutations.isEmpty)

        print("PASS UniFiPlanning DNS zone routing plan, ordering, conflicts and partial apply")
    }

    static func stepID(_ step: UniFiPlanning.DNSPlan.Step) -> UUID? {
        switch step {
        case .create: nil
        case .update(let policy, _), .delete(let policy), .unchanged(let policy), .kept(let policy): policy.id
        }
    }
}
