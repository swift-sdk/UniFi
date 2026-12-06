import Foundation

extension UniFi.Firewall.Policy {
    /// A new user-defined firewall policy, validated on construction and encoded in the
    /// shape the integration API expects (`createFirewallPolicy`).
    public struct Draft: Encodable, Sendable, Equatable {
        public enum Action: Sendable, Equatable {
            case allow(returnTraffic: Bool)
            case block
        }

        public enum IPVersion: String, Sendable, Equatable {
            case ipv4 = "IPV4"
            case both = "IPV4_AND_IPV6"
        }

        public enum TransportProtocol: String, Sendable, Equatable {
            case tcp = "TCP"
            case udp = "UDP"
        }

        public enum ConnectionState: String, Sendable, Equatable, CaseIterable {
            case new = "NEW"
            case invalid = "INVALID"
            case established = "ESTABLISHED"
            case related = "RELATED"
        }

        /// A zone, optionally narrowed to addresses (IPv4 or IPv4/prefix) and ports.
        public struct Endpoint: Sendable, Equatable {
            public let zoneID: UUID
            public let addresses: [String]
            public let ports: [Int]

            public init(zoneID: UUID, addresses: [String] = [], ports: [Int] = []) throws {
                guard Set(addresses).count == addresses.count,
                      Set(ports).count == ports.count,
                      addresses.allSatisfy(Draft.isIPv4OrSubnet),
                      ports.allSatisfy({ (1...65535).contains($0) }) else {
                    throw UniFi.Failure.invalidMutation
                }
                self.zoneID = zoneID
                self.addresses = addresses
                self.ports = ports
            }
        }

        public let name: String
        public let action: Action
        public let source: Endpoint
        public let destination: Endpoint
        public let ipVersion: IPVersion
        public let transport: TransportProtocol?
        public let states: [ConnectionState]
        public let loggingEnabled: Bool

        public init(
            name: String,
            action: Action,
            source: Endpoint,
            destination: Endpoint,
            ipVersion: IPVersion = .ipv4,
            transport: TransportProtocol? = nil,
            states: [ConnectionState] = [],
            loggingEnabled: Bool = false
        ) throws {
            let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  Set(states).count == states.count else {
                throw UniFi.Failure.invalidMutation
            }
            // IPv4 literals only make sense in an IPv4 policy.
            if !(source.addresses.isEmpty && destination.addresses.isEmpty), ipVersion != .ipv4 {
                throw UniFi.Failure.invalidMutation
            }
            self.name = trimmed
            self.action = action
            self.source = source
            self.destination = destination
            self.ipVersion = ipVersion
            self.transport = transport
            self.states = states
            self.loggingEnabled = loggingEnabled
        }

        static func isIPv4OrSubnet(_ value: String) -> Bool {
            let parts = value.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 1 || parts.count == 2 else { return false }
            let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4, octets.allSatisfy({ octet in
                guard let number = Int(octet), String(number) == octet else { return false }
                return (0...255).contains(number)
            }) else {
                return false
            }
            if parts.count == 2 {
                guard let prefix = Int(parts[1]), String(prefix) == parts[1] else { return false }
                return (0...32).contains(prefix)
            }
            return true
        }

        private enum Keys: String, CodingKey {
            case name, enabled, loggingEnabled, action, source, destination, ipProtocolScope, connectionStateFilter
            case type, allowReturnTraffic, zoneId, trafficFilter, ipAddressFilter, portFilter
            case matchOpposite, items, value, ipVersion, protocolFilter, `protocol`
        }

        public func encode(to encoder: Encoder) throws {
            var root = encoder.container(keyedBy: Keys.self)
            try root.encode(name, forKey: .name)
            try root.encode(true, forKey: .enabled)
            try root.encode(loggingEnabled, forKey: .loggingEnabled)

            var actionBox = root.nestedContainer(keyedBy: Keys.self, forKey: .action)
            switch action {
            case .allow(let returnTraffic):
                try actionBox.encode("ALLOW", forKey: .type)
                try actionBox.encode(returnTraffic, forKey: .allowReturnTraffic)
            case .block:
                try actionBox.encode("BLOCK", forKey: .type)
            }

            try encode(source, in: &root, forKey: .source)
            try encode(destination, in: &root, forKey: .destination)

            var scope = root.nestedContainer(keyedBy: Keys.self, forKey: .ipProtocolScope)
            try scope.encode(ipVersion.rawValue, forKey: .ipVersion)
            if let transport {
                var filter = scope.nestedContainer(keyedBy: Keys.self, forKey: .protocolFilter)
                try filter.encode("NAMED_PROTOCOL", forKey: .type)
                try filter.encode(false, forKey: .matchOpposite)
                var named = filter.nestedContainer(keyedBy: Keys.self, forKey: .protocol)
                try named.encode(transport.rawValue, forKey: .name)
            }

            if !states.isEmpty {
                try root.encode(states.map(\.rawValue), forKey: .connectionStateFilter)
            }
        }

        private func encode(
            _ endpoint: Endpoint,
            in root: inout KeyedEncodingContainer<Keys>,
            forKey key: Keys
        ) throws {
            var box = root.nestedContainer(keyedBy: Keys.self, forKey: key)
            try box.encode(endpoint.zoneID.uuidString.lowercased(), forKey: .zoneId)
            guard !(endpoint.addresses.isEmpty && endpoint.ports.isEmpty) else { return }

            var filter = box.nestedContainer(keyedBy: Keys.self, forKey: .trafficFilter)
            try filter.encode(endpoint.addresses.isEmpty ? "PORT" : "IP_ADDRESS", forKey: .type)
            if !endpoint.addresses.isEmpty {
                var addresses = filter.nestedContainer(keyedBy: Keys.self, forKey: .ipAddressFilter)
                try addresses.encode("IP_ADDRESSES", forKey: .type)
                try addresses.encode(false, forKey: .matchOpposite)
                var items = addresses.nestedUnkeyedContainer(forKey: .items)
                for address in endpoint.addresses {
                    var item = items.nestedContainer(keyedBy: Keys.self)
                    try item.encode(address.contains("/") ? "SUBNET" : "IP_ADDRESS", forKey: .type)
                    try item.encode(address, forKey: .value)
                }
            }
            if !endpoint.ports.isEmpty {
                var ports = filter.nestedContainer(keyedBy: Keys.self, forKey: .portFilter)
                try ports.encode("PORTS", forKey: .type)
                try ports.encode(false, forKey: .matchOpposite)
                var items = ports.nestedUnkeyedContainer(forKey: .items)
                for port in endpoint.ports {
                    var item = items.nestedContainer(keyedBy: Keys.self)
                    try item.encode("PORT_NUMBER", forKey: .type)
                    try item.encode(port, forKey: .value)
                }
            }
        }
    }

    /// User-defined policies of one source/destination zone pair, in evaluation order:
    /// `beforeSystemDefined` runs ahead of UniFi's own policies for the pair.
    public struct Ordering: Codable, Sendable, Equatable {
        public var beforeSystemDefined: [UUID]
        public var afterSystemDefined: [UUID]

        public init(beforeSystemDefined: [UUID], afterSystemDefined: [UUID]) {
            self.beforeSystemDefined = beforeSystemDefined
            self.afterSystemDefined = afterSystemDefined
        }

        private enum Keys: String, CodingKey {
            case beforeSystemDefined, afterSystemDefined
        }

        public func encode(to encoder: Encoder) throws {
            var box = encoder.container(keyedBy: Keys.self)
            try box.encode(beforeSystemDefined.map { $0.uuidString.lowercased() }, forKey: .beforeSystemDefined)
            try box.encode(afterSystemDefined.map { $0.uuidString.lowercased() }, forKey: .afterSystemDefined)
        }

        /// The same policies with `id` moved to the very front.
        public func placingFirst(_ id: UUID) throws -> Ordering {
            guard (beforeSystemDefined + afterSystemDefined).contains(id) else {
                throw UniFi.Failure.invalidMutation
            }
            return Ordering(
                beforeSystemDefined: [id] + beforeSystemDefined.filter { $0 != id },
                afterSystemDefined: afterSystemDefined.filter { $0 != id }
            )
        }

        /// The same policies with `id` moved to directly after `anchor`, in anchor's group.
        public func placing(_ id: UUID, after anchor: UUID) throws -> Ordering {
            let all = beforeSystemDefined + afterSystemDefined
            guard id != anchor, all.contains(id), all.contains(anchor) else {
                throw UniFi.Failure.invalidMutation
            }
            func insert(_ list: [UUID]) -> [UUID] {
                var result = list.filter { $0 != id }
                guard let position = result.firstIndex(of: anchor) else { return result }
                result.insert(id, at: position + 1)
                return result
            }
            return Ordering(
                beforeSystemDefined: insert(beforeSystemDefined),
                afterSystemDefined: insert(afterSystemDefined)
            )
        }

        static func query(source: UUID, destination: UUID) -> [URLQueryItem] {
            [
                URLQueryItem(name: "sourceFirewallZoneId", value: source.uuidString.lowercased()),
                URLQueryItem(name: "destinationFirewallZoneId", value: destination.uuidString.lowercased()),
            ]
        }
    }

    struct OrderingEnvelope: Codable, Sendable {
        let orderedFirewallPolicyIds: Ordering
    }
}
