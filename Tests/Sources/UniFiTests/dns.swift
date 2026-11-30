import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Milieu
import UniFi

private enum DNSTestFailure: Error {
    case assertion(line: Int)
    case mockExhausted
    case rejected
}

private struct DNSCredentials: CredentialProvider {
    func resolve(_ reference: CredentialReference) async throws -> CredentialMaterial {
        CredentialMaterial(Data("fixture-only-api-key".utf8))
    }
}

private actor DNSTransport: UniFi.Transport {
    private let replies: [UniFi.HTTPResult]
    private var sent: [URLRequest] = []

    init(_ replies: [UniFi.HTTPResult]) {
        self.replies = replies
    }

    func send(_ request: URLRequest) async throws -> UniFi.HTTPResult {
        guard sent.count < replies.count else { throw DNSTestFailure.mockExhausted }
        let next = replies[sent.count]
        sent.append(request)
        return next
    }

    func requests() -> [URLRequest] { sent }
}

private actor DNSApprover: UniFi.MutationApprover {
    let allowed: Bool
    private var reviews: [UniFi.MutationReview] = []

    init(allowed: Bool) { self.allowed = allowed }

    func approve(_ review: UniFi.MutationReview) async throws {
        reviews.append(review)
        guard allowed else { throw DNSTestFailure.rejected }
    }

    func recorded() -> [UniFi.MutationReview] { reviews }
}

/// Fixtures use the example values of the official v11.0.97 DNS policy schemas.
struct DNSTests {
    static func run() async throws {
        guard
            let gateway = URL(string: "https://controller.example:8443"),
            let siteID = UUID(uuidString: "00000000-0000-0000-0000-000000000001"),
            let policyID = UUID(uuidString: "00000000-0000-0000-0000-00000000000A")
        else {
            throw DNSTestFailure.assertion(line: #line)
        }
        let site = siteID.uuidString.lowercased()
        let policyPath = "/proxy/network/integration/v1/sites/\(site)/dns/policies/\(policyID.uuidString.lowercased())"

        func check(_ condition: Bool, line: Int = #line) throws {
            if !condition { throw DNSTestFailure.assertion(line: line) }
        }
        func reply(_ status: Int, _ body: String) -> UniFi.HTTPResult {
            UniFi.HTTPResult(status: status, body: Data(body.utf8))
        }
        func client(_ transport: DNSTransport) throws -> UniFi.Client {
            try UniFi.Client(gateway: gateway, credentials: DNSCredentials(), transport: transport)
        }
        func object(_ data: Data?) throws -> NSDictionary {
            guard let data, let value = try JSONSerialization.jsonObject(with: data) as? NSDictionary else {
                throw DNSTestFailure.assertion(line: #line)
            }
            return value
        }
        func policy(_ fields: String, id: String = "00000000-0000-0000-0000-00000000000a", enabled: Bool = true) -> String {
            #"{"id":""# + id + #"","enabled":\#(enabled),"metadata":{"origin":"USER_DEFINED"},"# + fields + "}"
        }

        let wire: [(fields: String, record: UniFi.DNS.Record)] = [
            (
                #""type":"A_RECORD","domain":"example.com","ipv4Address":"192.168.1.10","ttlSeconds":14400"#,
                .a(domain: "example.com", ipv4Address: "192.168.1.10", ttlSeconds: 14400)
            ),
            (
                #""type":"AAAA_RECORD","domain":"example.com","ipv6Address":"cafe::babe","ttlSeconds":14400"#,
                .aaaa(domain: "example.com", ipv6Address: "cafe::babe", ttlSeconds: 14400)
            ),
            (
                #""type":"CNAME_RECORD","domain":"example.com","targetDomain":"target.example.com","ttlSeconds":14400"#,
                .cname(domain: "example.com", targetDomain: "target.example.com", ttlSeconds: 14400)
            ),
            (
                #""type":"MX_RECORD","domain":"example.com","mailServerDomain":"mail.example.com","priority":255"#,
                .mx(domain: "example.com", mailServerDomain: "mail.example.com", priority: 255)
            ),
            (
                #""type":"TXT_RECORD","domain":"example.com","text":"This is an example value of a TXT DNS Record.""#,
                .txt(domain: "example.com", text: "This is an example value of a TXT DNS Record.")
            ),
            (
                #""type":"SRV_RECORD","domain":"example.com","service":"_ldap","protocol":"_tcp","serverDomain":"server.example.com","port":389,"priority":255,"weight":128"#,
                .srv(domain: "example.com", service: "_ldap", protocol: "_tcp", serverDomain: "server.example.com", port: 389, priority: 255, weight: 128)
            ),
            (
                #""type":"FORWARD_DOMAIN","domain":"example.com","ipAddress":"8.8.4.4""#,
                .forwardDomain(domain: "example.com", ipAddress: "8.8.4.4")
            ),
        ]
        try check(Set(wire.map(\.record.kind)) == Set(UniFi.DNS.Record.Kind.allCases))

        // Every variant decodes from its response shape and encodes to exactly its request shape.
        for (fields, record) in wire {
            let decoded = try JSONDecoder().decode(UniFi.DNS.Policy.self, from: Data(policy(fields).utf8))
            try check(decoded.record == record)
            try check(decoded.id == policyID && decoded.enabled && decoded.metadata.origin == "USER_DEFINED")
            let encoded = try object(try JSONEncoder().encode(try decoded.draft))
            let expected = try object(Data(("{\"enabled\":true," + fields + "}").utf8))
            try check(encoded == expected)
        }

        // List: page envelope, all variants, pagination and filter query.
        let page = #"{"data":["# + wire.enumerated().map { index, entry in
            policy(entry.fields, id: String(format: "00000000-0000-0000-0000-%012d", index + 1))
        }.joined(separator: ",") + #"],"count":7,"offset":25,"limit":10,"totalCount":40}"#
        let listTransport = DNSTransport([reply(200, page)])
        let filter = "and(domain.like('*.example.lan'), ipv4Address.eq('192.168.1.10'), text.eq('a+b&c=d'))"
        let listed = try await client(listTransport).network.site(siteID).dns.policies.list(
            page: try .init(offset: 25, limit: 10),
            filter: filter
        )
        try check(listed.data.map(\.record) == wire.map(\.record))
        try check(listed.count == 7 && listed.offset == 25 && listed.limit == 10 && listed.totalCount == 40)
        let listRequest = await listTransport.requests()[0]
        try check(listRequest.httpMethod == "GET")
        try check(listRequest.url?.path == "/proxy/network/integration/v1/sites/\(site)/dns/policies")
        guard let listURL = listRequest.url,
              let listComponents = URLComponents(url: listURL, resolvingAgainstBaseURL: false)
        else {
            throw DNSTestFailure.assertion(line: #line)
        }
        try check(listComponents.queryItems?.map(\.name) == ["offset", "limit", "filter"])
        try check(listComponents.queryItems?.first { $0.name == "filter" }?.value == filter)
        try check(listComponents.percentEncodedQuery?.contains("+") == false)
        try check(listComponents.percentEncodedQuery?.contains("a%2Bb%26c%3Dd") == true)

        let unfiltered = DNSTransport([reply(200, #"{"data":[],"count":0,"offset":0,"limit":25,"totalCount":0}"#)])
        _ = try await client(unfiltered).network.site(siteID).dns.policies.list()
        try check(await unfiltered.requests()[0].url?.query == "offset=0&limit=25")

        // Get.
        let getTransport = DNSTransport([reply(200, policy(wire[0].fields))])
        let fetched = try await client(getTransport).network.site(siteID).dns.policies.get(policyID)
        try check(fetched.record == wire[0].record)
        let getRequest = await getTransport.requests()[0]
        try check(getRequest.httpMethod == "GET" && getRequest.url?.path == policyPath && getRequest.url?.query == nil)

        // Create: approval first, POST, 201, server-generated id preserved.
        let wildcard = UniFi.DNS.Record.a(domain: "*.example.lan", ipv4Address: "192.168.1.10", ttlSeconds: 0)
        let wildcardFields = #""type":"A_RECORD","domain":"*.example.lan","ipv4Address":"192.168.1.10","ttlSeconds":0"#
        let createTransport = DNSTransport([reply(201, policy(wildcardFields))])
        let createApprover = DNSApprover(allowed: true)
        let created = try await client(createTransport).mutations(approvedBy: createApprover)
            .site(siteID).dns.policies.create(try .init(wildcard))
        try check(created.id == policyID && created.record == wildcard)
        let createRequest = await createTransport.requests()[0]
        try check(createRequest.httpMethod == "POST")
        try check(createRequest.url?.path == "/proxy/network/integration/v1/sites/\(site)/dns/policies")
        try check(createRequest.value(forHTTPHeaderField: "Content-Type") == "application/json")
        try check(try object(createRequest.httpBody) == (try object(Data(("{\"enabled\":true," + wildcardFields + "}").utf8))))
        if case .createDNSPolicy(let reviewed, let proposed) = await createApprover.recorded().first {
            try check(reviewed == siteID && proposed.record == wildcard)
        } else {
            throw DNSTestFailure.assertion(line: #line)
        }

        // A create answered with 200 instead of the documented 201 is not treated as success.
        let wrongStatus = DNSTransport([reply(200, policy(wildcardFields))])
        do {
            _ = try await client(wrongStatus).mutations(approvedBy: DNSApprover(allowed: true))
                .site(siteID).dns.policies.create(try .init(wildcard))
            throw DNSTestFailure.assertion(line: #line)
        } catch UniFi.Failure.httpStatus(let status) {
            try check(status == 200)
        }

        // Update: GET before, review, full-replacement PUT on the same id.
        let replacement = UniFi.DNS.Record.a(domain: "example.com", ipv4Address: "192.168.1.20", ttlSeconds: 300)
        let replacedFields = #""type":"A_RECORD","domain":"example.com","ipv4Address":"192.168.1.20","ttlSeconds":300"#
        let updateTransport = DNSTransport([reply(200, policy(wire[0].fields)), reply(200, policy(replacedFields, enabled: false))])
        let updateApprover = DNSApprover(allowed: true)
        let updated = try await client(updateTransport).mutations(approvedBy: updateApprover)
            .site(siteID).dns.policies.update(policyID, to: try .init(replacement, enabled: false))
        try check(updated.id == policyID && updated.record == replacement && !updated.enabled)
        let updateRequests = await updateTransport.requests()
        try check(updateRequests.map(\.httpMethod) == ["GET", "PUT"])
        try check(updateRequests.allSatisfy { $0.url?.path == policyPath })
        try check(try object(updateRequests[1].httpBody) == (try object(Data(("{\"enabled\":false," + replacedFields + "}").utf8))))
        if case .updateDNSPolicy(_, let before, let proposed) = await updateApprover.recorded().first {
            try check(before.record == wire[0].record && proposed.record == replacement && !proposed.enabled)
        } else {
            throw DNSTestFailure.assertion(line: #line)
        }

        // Delete: GET before, review, DELETE with an empty 200 body.
        let deleteTransport = DNSTransport([reply(200, policy(wire[0].fields)), reply(200, "")])
        try await client(deleteTransport).mutations(approvedBy: DNSApprover(allowed: true))
            .site(siteID).dns.policies.delete(policyID)
        try check((await deleteTransport.requests()).map(\.httpMethod) == ["GET", "DELETE"])

        // Denied approval sends no mutation.
        let deniedTransport = DNSTransport([reply(200, policy(wire[0].fields))])
        do {
            try await client(deniedTransport).mutations(approvedBy: DNSApprover(allowed: false))
                .site(siteID).dns.policies.delete(policyID)
            throw DNSTestFailure.assertion(line: #line)
        } catch UniFi.Failure.mutationNotApproved {}
        try check((await deniedTransport.requests()).count == 1)

        // A nonexistent id surfaces the status of the pre-read and never reaches DELETE.
        let missingBody = #"{"statusCode":404,"statusName":"NOT_FOUND","code":"api.entity.not-found","message":"Not found"}"#
        let missingTransport = DNSTransport([reply(404, missingBody)])
        do {
            try await client(missingTransport).mutations(approvedBy: DNSApprover(allowed: true))
                .site(siteID).dns.policies.delete(policyID)
            throw DNSTestFailure.assertion(line: #line)
        } catch UniFi.Failure.httpStatus(let status) {
            try check(status == 404)
        }
        try check((await missingTransport.requests()).map(\.httpMethod) == ["GET"])

        // Error statuses on writes are reported without the body.
        let rejectedTransport = DNSTransport([reply(400, #"{"statusCode":400,"message":"private detail"}"#)])
        do {
            _ = try await client(rejectedTransport).mutations(approvedBy: DNSApprover(allowed: true))
                .site(siteID).dns.policies.create(try .init(wildcard))
            throw DNSTestFailure.assertion(line: #line)
        } catch UniFi.Failure.httpStatus(let status) {
            try check(status == 400)
        }

        // Undocumented types and missing variant fields are decoding failures, not partial policies.
        do {
            _ = try JSONDecoder().decode(UniFi.DNS.Policy.self, from: Data(policy(#""type":"PTR_RECORD","domain":"example.com""#).utf8))
            throw DNSTestFailure.assertion(line: #line)
        } catch is DecodingError {}
        let truncated = DNSTransport([reply(200, policy(#""type":"A_RECORD","domain":"example.com","ttlSeconds":0"#))])
        do {
            _ = try await client(truncated).network.site(siteID).dns.policies.get(policyID)
            throw DNSTestFailure.assertion(line: #line)
        } catch let failure as UniFi.DecodingFailure {
            try check(failure.kind == .missing_key && failure.field == "ipv4Address")
        }

        // Documented bounds only: TTL ranges differ per type; wildcards and syntax are left to the gateway.
        func rejects(_ record: UniFi.DNS.Record) throws {
            do {
                _ = try UniFi.DNS.Draft(record)
                throw DNSTestFailure.assertion(line: #line)
            } catch UniFi.Failure.invalidMutation {}
        }
        _ = try UniFi.DNS.Draft(.a(domain: "*.lan", ipv4Address: "192.168.1.10", ttlSeconds: 86_400))
        _ = try UniFi.DNS.Draft(.cname(domain: "example.com", targetDomain: "target.example.com", ttlSeconds: 604_800))
        _ = try UniFi.DNS.Draft(.a(domain: String(repeating: "a", count: 127), ipv4Address: "192.168.1.10", ttlSeconds: 0))
        try rejects(.a(domain: "example.com", ipv4Address: "192.168.1.10", ttlSeconds: 86_401))
        try rejects(.aaaa(domain: "example.com", ipv6Address: "cafe::babe", ttlSeconds: -1))
        try rejects(.cname(domain: "example.com", targetDomain: "target.example.com", ttlSeconds: 604_801))
        try rejects(.a(domain: String(repeating: "a", count: 128), ipv4Address: "192.168.1.10", ttlSeconds: 0))
        try rejects(.a(domain: "", ipv4Address: "192.168.1.10", ttlSeconds: 0))
        try rejects(.txt(domain: "example.com", text: String(repeating: "t", count: 1_025)))
        try rejects(.mx(domain: "example.com", mailServerDomain: "mail.example.com", priority: 65_536))
        try rejects(.srv(domain: "example.com", service: "_ldap", protocol: "_tcp", serverDomain: "server.example.com", port: 65_536, priority: 0, weight: 0))
        try rejects(.forwardDomain(domain: "example.com", ipAddress: ""))

        print("PASS UniFi DNS policies")
    }
}
