import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Milieu
import UniFi

private enum PolicyTestFailure: Error {
    case assertion
    case mockExhausted
}

private struct PolicyTestCredentials: CredentialProvider {
    func resolve(_ reference: CredentialReference) async throws -> CredentialMaterial {
        CredentialMaterial(Data("fixture-only-api-key".utf8))
    }
}

private actor PolicyReplies: UniFi.Transport {
    private let replies: [UniFi.HTTPResult]
    private var sent: [URLRequest] = []

    init(_ replies: [UniFi.HTTPResult]) {
        self.replies = replies
    }

    func send(_ request: URLRequest) async throws -> UniFi.HTTPResult {
        guard sent.count < replies.count else { throw PolicyTestFailure.mockExhausted }
        let next = replies[sent.count]
        sent.append(request)
        return next
    }

    func requests() -> [URLRequest] { sent }
}

private struct AllowAll: UniFi.MutationApprover {
    func approve(_ review: UniFi.MutationReview) async throws {}
}

struct PolicyMutationTests {
    static func run() async throws {
        func check(_ condition: Bool) throws {
            if !condition { throw PolicyTestFailure.assertion }
        }
        func response(_ status: Int, _ body: String) -> UniFi.HTTPResult {
            UniFi.HTTPResult(status: status, body: Data(body.utf8))
        }
        func object(_ data: Data?) throws -> [String: Any] {
            guard let data, let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw PolicyTestFailure.assertion
            }
            return value
        }

        guard let gateway = URL(string: "https://controller.example:8443") else {
            throw PolicyTestFailure.assertion
        }
        let siteID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
        let vpn = UUID(uuidString: "00000000-0000-0000-0000-00000000000A")!
        let dmz = UUID(uuidString: "00000000-0000-0000-0000-00000000000B")!
        let first = UUID(uuidString: "00000000-0000-0000-0000-000000000011")!
        let second = UUID(uuidString: "00000000-0000-0000-0000-000000000012")!
        let created = UUID(uuidString: "00000000-0000-0000-0000-000000000013")!

        // Encoding matches what the gateway itself returns for such policies.
        let allow = try UniFi.Firewall.Policy.Draft(
            name: " moxy > proxy-box 443 ",
            action: .allow(returnTraffic: true),
            source: .init(zoneID: vpn, addresses: ["10.100.0.1/32"]),
            destination: .init(zoneID: dmz, addresses: ["10.90.20.15"], ports: [443]),
            transport: .tcp
        )
        try check(allow.name == "moxy > proxy-box 443")
        let allowBody = try object(try JSONEncoder().encode(allow))
        try check(allowBody["enabled"] as? Bool == true)
        try check(allowBody["loggingEnabled"] as? Bool == false)
        try check(allowBody["connectionStateFilter"] == nil)
        let action = allowBody["action"] as? [String: Any]
        try check(action?["type"] as? String == "ALLOW" && action?["allowReturnTraffic"] as? Bool == true)
        let source = allowBody["source"] as? [String: Any]
        try check(source?["zoneId"] as? String == vpn.uuidString.lowercased())
        let sourceFilter = source?["trafficFilter"] as? [String: Any]
        try check(sourceFilter?["type"] as? String == "IP_ADDRESS")
        let sourceItems = (sourceFilter?["ipAddressFilter"] as? [String: Any])?["items"] as? [[String: Any]]
        try check(sourceItems?.first?["type"] as? String == "SUBNET" && sourceItems?.first?["value"] as? String == "10.100.0.1/32")
        let destinationFilter = (allowBody["destination"] as? [String: Any])?["trafficFilter"] as? [String: Any]
        let destinationItems = (destinationFilter?["ipAddressFilter"] as? [String: Any])?["items"] as? [[String: Any]]
        try check(destinationItems?.first?["type"] as? String == "IP_ADDRESS")
        let portItems = (destinationFilter?["portFilter"] as? [String: Any])?["items"] as? [[String: Any]]
        try check(portItems?.first?["type"] as? String == "PORT_NUMBER" && portItems?.first?["value"] as? Int == 443)
        let scope = allowBody["ipProtocolScope"] as? [String: Any]
        try check(scope?["ipVersion"] as? String == "IPV4")
        let named = (scope?["protocolFilter"] as? [String: Any])?["protocol"] as? [String: Any]
        try check(named?["name"] as? String == "TCP")

        let block = try UniFi.Firewall.Policy.Draft(
            name: "moxy > rest of DMZ",
            action: .block,
            source: .init(zoneID: vpn, addresses: ["10.100.0.1/32"]),
            destination: .init(zoneID: dmz),
            states: [.new, .invalid]
        )
        let blockBody = try object(try JSONEncoder().encode(block))
        try check((blockBody["action"] as? [String: Any])?.count == 1)
        try check(blockBody["connectionStateFilter"] as? [String] == ["NEW", "INVALID"])
        try check((blockBody["destination"] as? [String: Any])?["trafficFilter"] == nil)
        try check((blockBody["ipProtocolScope"] as? [String: Any])?["protocolFilter"] == nil)

        // Validation.
        for bad in ["10.0.0", "10.0.0.256", "10.0.0.1/33", "010.0.0.1", "host.lan", "10.0.0.1/"] {
            do {
                _ = try UniFi.Firewall.Policy.Draft.Endpoint(zoneID: vpn, addresses: [bad])
                throw PolicyTestFailure.assertion
            } catch UniFi.Failure.invalidMutation {}
        }
        do {
            _ = try UniFi.Firewall.Policy.Draft.Endpoint(zoneID: vpn, ports: [0])
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}
        do {
            _ = try UniFi.Firewall.Policy.Draft(
                name: "v6", action: .block,
                source: .init(zoneID: vpn, addresses: ["10.0.0.1"]), destination: .init(zoneID: dmz),
                ipVersion: .both
            )
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}

        // Ordering.
        let ordering = UniFi.Firewall.Policy.Ordering(beforeSystemDefined: [first, second, created], afterSystemDefined: [])
        try check(try ordering.placingFirst(created).beforeSystemDefined == [created, first, second])
        try check(try ordering.placing(created, after: first).beforeSystemDefined == [first, created, second])
        let split = UniFi.Firewall.Policy.Ordering(beforeSystemDefined: [created], afterSystemDefined: [first, second])
        let moved = try split.placing(created, after: first)
        try check(moved.beforeSystemDefined.isEmpty && moved.afterSystemDefined == [first, created, second])
        do {
            _ = try ordering.placing(created, after: created)
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}
        do {
            _ = try ordering.placingFirst(dmz)
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}

        // create: one POST of the draft.
        let createdJSON = #"{"id":"00000000-0000-0000-0000-000000000013","name":"moxy > proxy-box 443","index":10000,"enabled":true,"loggingEnabled":false,"metadata":{"origin":"USER_DEFINED"},"action":{"type":"ALLOW","allowReturnTraffic":true},"source":{"zoneId":"00000000-0000-0000-0000-00000000000a"},"destination":{"zoneId":"00000000-0000-0000-0000-00000000000b"},"ipProtocolScope":{"ipVersion":"IPV4"}}"#
        let createReplies = PolicyReplies([response(201, createdJSON)])
        let createClient = try UniFi.Client(gateway: gateway, credentials: PolicyTestCredentials(), transport: createReplies)
        let policies = createClient.mutations(approvedBy: AllowAll()).site(siteID).firewall.policies
        let made = try await policies.create(allow)
        try check(made.id == created)
        let createRequests = await createReplies.requests()
        try check(createRequests.map(\.httpMethod) == ["POST"])
        try check(createRequests[0].url?.path.hasSuffix("/firewall/policies") == true)

        // reorder: GET the pair, PUT the new order, both with the zone pair in the query.
        let orderJSON = #"{"orderedFirewallPolicyIds":{"beforeSystemDefined":["00000000-0000-0000-0000-000000000011","00000000-0000-0000-0000-000000000012","00000000-0000-0000-0000-000000000013"],"afterSystemDefined":[]}}"#
        let placedJSON = #"{"orderedFirewallPolicyIds":{"beforeSystemDefined":["00000000-0000-0000-0000-000000000013","00000000-0000-0000-0000-000000000011","00000000-0000-0000-0000-000000000012"],"afterSystemDefined":[]}}"#
        let orderReplies = PolicyReplies([response(200, orderJSON), response(200, placedJSON)])
        let orderClient = try UniFi.Client(gateway: gateway, credentials: PolicyTestCredentials(), transport: orderReplies)
        let orderAPI = orderClient.mutations(approvedBy: AllowAll()).site(siteID).firewall.policies
        let placed = try await orderAPI.reorder(source: vpn, destination: dmz, to: try ordering.placingFirst(created))
        try check(placed.beforeSystemDefined.first == created)
        let orderRequests = await orderReplies.requests()
        try check(orderRequests.map(\.httpMethod) == ["GET", "PUT"])
        for request in orderRequests {
            let query = request.url?.query ?? ""
            try check(query.contains("sourceFirewallZoneId=\(vpn.uuidString.lowercased())"))
            try check(query.contains("destinationFirewallZoneId=\(dmz.uuidString.lowercased())"))
        }
        let putBody = try object(orderRequests[1].httpBody)
        let putIDs = (putBody["orderedFirewallPolicyIds"] as? [String: Any])?["beforeSystemDefined"] as? [String]
        try check(putIDs == [created, first, second].map { $0.uuidString.lowercased() })

        // reorder refuses a different set of policies before asking for approval.
        let staleReplies = PolicyReplies([response(200, orderJSON)])
        let staleClient = try UniFi.Client(gateway: gateway, credentials: PolicyTestCredentials(), transport: staleReplies)
        do {
            _ = try await staleClient.mutations(approvedBy: AllowAll()).site(siteID).firewall.policies.reorder(
                source: vpn, destination: dmz,
                to: .init(beforeSystemDefined: [first, second], afterSystemDefined: [])
            )
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}
        try check((await staleReplies.requests()).count == 1)

        // delete: user-defined only.
        let deleteReplies = PolicyReplies([response(200, createdJSON), response(200, "")])
        let deleteClient = try UniFi.Client(gateway: gateway, credentials: PolicyTestCredentials(), transport: deleteReplies)
        try await deleteClient.mutations(approvedBy: AllowAll()).site(siteID).firewall.policies.delete(created)
        try check((await deleteReplies.requests()).map(\.httpMethod) == ["GET", "DELETE"])

        let systemJSON = createdJSON.replacingOccurrences(of: "USER_DEFINED", with: "SYSTEM_DEFINED")
        let systemReplies = PolicyReplies([response(200, systemJSON)])
        let systemClient = try UniFi.Client(gateway: gateway, credentials: PolicyTestCredentials(), transport: systemReplies)
        do {
            try await systemClient.mutations(approvedBy: AllowAll()).site(siteID).firewall.policies.delete(created)
            throw PolicyTestFailure.assertion
        } catch UniFi.Failure.invalidMutation {}
        try check((await systemReplies.requests()).map(\.httpMethod) == ["GET"])

        print("PASS UniFi firewall policy drafts, create, reorder and delete")
    }
}
