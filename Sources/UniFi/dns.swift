import Foundation

extension UniFi {
    /// DNS policies of the Network Integration API (`/v1/sites/{siteId}/dns/policies`).
    /// Published since Network API v10.1.84; the contract is unchanged through v11.0.97.
    /// Every policy holds exactly one domain; the API has no grouping or bulk operations.
    public enum DNS {
        /// A DNS policy as the gateway reports it.
        public struct Policy: Decodable, Sendable, Equatable {
            public let id: UUID
            public let enabled: Bool
            public let metadata: Metadata
            public let record: Record

            private enum CodingKeys: String, CodingKey {
                case id, enabled, metadata
            }

            public init(from decoder: any Decoder) throws {
                let container = try decoder.container(keyedBy: CodingKeys.self)
                id = try container.decode(UUID.self, forKey: .id)
                enabled = try container.decode(Bool.self, forKey: .enabled)
                metadata = try container.decode(Metadata.self, forKey: .metadata)
                record = try Record(from: decoder)
            }

            /// The update body that reproduces this policy as is.
            public var draft: Draft {
                get throws { try Draft(record, enabled: enabled) }
            }
        }

        /// The variant-specific part of a policy, discriminated on the wire by `type`.
        /// `forwardDomain` forwards queries for `domain` to another DNS server rather than answering them.
        public enum Record: Codable, Sendable, Equatable {
            case a(domain: String, ipv4Address: String, ttlSeconds: Int)
            case aaaa(domain: String, ipv6Address: String, ttlSeconds: Int)
            case cname(domain: String, targetDomain: String, ttlSeconds: Int)
            case mx(domain: String, mailServerDomain: String, priority: Int)
            case txt(domain: String, text: String)
            case srv(domain: String, service: String, protocol: String, serverDomain: String, port: Int, priority: Int, weight: Int)
            case forwardDomain(domain: String, ipAddress: String)

            public enum Kind: String, Codable, Sendable, CaseIterable {
                case a = "A_RECORD"
                case aaaa = "AAAA_RECORD"
                case cname = "CNAME_RECORD"
                case mx = "MX_RECORD"
                case txt = "TXT_RECORD"
                case srv = "SRV_RECORD"
                case forwardDomain = "FORWARD_DOMAIN"
            }

            private enum CodingKeys: String, CodingKey {
                case type, domain, ipv4Address, ipv6Address, targetDomain, ttlSeconds
                case mailServerDomain, priority, text, service, `protocol`, serverDomain, port, weight, ipAddress
            }

            public var kind: Kind {
                switch self {
                case .a: .a
                case .aaaa: .aaaa
                case .cname: .cname
                case .mx: .mx
                case .txt: .txt
                case .srv: .srv
                case .forwardDomain: .forwardDomain
                }
            }

            public var domain: String {
                switch self {
                case .a(let domain, _, _),
                     .aaaa(let domain, _, _),
                     .cname(let domain, _, _),
                     .mx(let domain, _, _),
                     .txt(let domain, _),
                     .srv(let domain, _, _, _, _, _, _),
                     .forwardDomain(let domain, _):
                    domain
                }
            }

            public init(from decoder: any Decoder) throws {
                let c = try decoder.container(keyedBy: CodingKeys.self)
                let domain = try c.decode(String.self, forKey: .domain)
                switch try c.decode(Kind.self, forKey: .type) {
                case .a:
                    self = .a(
                        domain: domain,
                        ipv4Address: try c.decode(String.self, forKey: .ipv4Address),
                        ttlSeconds: try c.decode(Int.self, forKey: .ttlSeconds)
                    )
                case .aaaa:
                    self = .aaaa(
                        domain: domain,
                        ipv6Address: try c.decode(String.self, forKey: .ipv6Address),
                        ttlSeconds: try c.decode(Int.self, forKey: .ttlSeconds)
                    )
                case .cname:
                    self = .cname(
                        domain: domain,
                        targetDomain: try c.decode(String.self, forKey: .targetDomain),
                        ttlSeconds: try c.decode(Int.self, forKey: .ttlSeconds)
                    )
                case .mx:
                    self = .mx(
                        domain: domain,
                        mailServerDomain: try c.decode(String.self, forKey: .mailServerDomain),
                        priority: try c.decode(Int.self, forKey: .priority)
                    )
                case .txt:
                    self = .txt(
                        domain: domain,
                        text: try c.decode(String.self, forKey: .text)
                    )
                case .srv:
                    self = .srv(
                        domain: domain,
                        service: try c.decode(String.self, forKey: .service),
                        protocol: try c.decode(String.self, forKey: .protocol),
                        serverDomain: try c.decode(String.self, forKey: .serverDomain),
                        port: try c.decode(Int.self, forKey: .port),
                        priority: try c.decode(Int.self, forKey: .priority),
                        weight: try c.decode(Int.self, forKey: .weight)
                    )
                case .forwardDomain:
                    self = .forwardDomain(
                        domain: domain,
                        ipAddress: try c.decode(String.self, forKey: .ipAddress)
                    )
                }
            }

            public func encode(to encoder: any Encoder) throws {
                var c = encoder.container(keyedBy: CodingKeys.self)
                try c.encode(kind, forKey: .type)
                try c.encode(domain, forKey: .domain)
                switch self {
                case .a(_, let address, let ttl):
                    try c.encode(address, forKey: .ipv4Address)
                    try c.encode(ttl, forKey: .ttlSeconds)
                case .aaaa(_, let address, let ttl):
                    try c.encode(address, forKey: .ipv6Address)
                    try c.encode(ttl, forKey: .ttlSeconds)
                case .cname(_, let target, let ttl):
                    try c.encode(target, forKey: .targetDomain)
                    try c.encode(ttl, forKey: .ttlSeconds)
                case .mx(_, let server, let priority):
                    try c.encode(server, forKey: .mailServerDomain)
                    try c.encode(priority, forKey: .priority)
                case .txt(_, let text):
                    try c.encode(text, forKey: .text)
                case .srv(_, let service, let proto, let server, let port, let priority, let weight):
                    try c.encode(service, forKey: .service)
                    try c.encode(proto, forKey: .protocol)
                    try c.encode(server, forKey: .serverDomain)
                    try c.encode(port, forKey: .port)
                    try c.encode(priority, forKey: .priority)
                    try c.encode(weight, forKey: .weight)
                case .forwardDomain(_, let address):
                    try c.encode(address, forKey: .ipAddress)
                }
            }
        }

        /// The create and update body ("Create or update DNS policy"). Updates (PUT) replace the whole policy.
        /// Validation covers only the documented length and range bounds; domain syntax, wildcards
        /// and address formats are left to the gateway.
        public struct Draft: Encodable, Sendable, Equatable {
            public let enabled: Bool
            public let record: Record

            private enum CodingKeys: String, CodingKey {
                case enabled
            }

            public init(_ record: Record, enabled: Bool = true) throws {
                func bounded(_ value: Int, _ range: ClosedRange<Int>) -> Bool { range.contains(value) }
                func name(_ value: String) -> Bool { (1...127).contains(value.count) }
                func filled(_ value: String) -> Bool { !value.isEmpty }

                let valid: Bool
                switch record {
                case .a(let domain, let address, let ttl):
                    valid = name(domain) && filled(address) && bounded(ttl, 0...86_400)
                case .aaaa(let domain, let address, let ttl):
                    valid = name(domain) && filled(address) && bounded(ttl, 0...86_400)
                case .cname(let domain, let target, let ttl):
                    valid = name(domain) && name(target) && bounded(ttl, 0...604_800)
                case .mx(let domain, let server, let priority):
                    valid = name(domain) && name(server) && bounded(priority, 0...65_535)
                case .txt(let domain, let text):
                    valid = name(domain) && (1...1_024).contains(text.count)
                case .srv(let domain, let service, let proto, let server, let port, let priority, let weight):
                    valid = name(domain) && filled(service) && filled(proto) && name(server)
                        && bounded(port, 0...65_535) && bounded(priority, 0...65_535) && bounded(weight, 0...65_535)
                case .forwardDomain(let domain, let address):
                    valid = name(domain) && filled(address)
                }
                guard valid else { throw Failure.invalidMutation }
                self.record = record
                self.enabled = enabled
            }

            public func encode(to encoder: any Encoder) throws {
                var container = encoder.container(keyedBy: CodingKeys.self)
                try container.encode(enabled, forKey: .enabled)
                try record.encode(to: encoder)
            }
        }
    }
}
