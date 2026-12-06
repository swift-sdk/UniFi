import Foundation

extension UniFi.Firewall.Zone {
    public struct Draft: Encodable, Sendable {
        public let name: String
        public let networkIds: [UUID]

        public init(name: String, networkIds: [UUID]) throws {
            guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  Set(networkIds).count == networkIds.count else {
                throw UniFi.Failure.invalidMutation
            }
            self.name = name
            self.networkIds = networkIds
        }
    }
}

extension UniFi.Firewall.Policy {
    public struct TelemetryPatch: Encodable, Sendable {
        public let loggingEnabled: Bool?
        public let reportFlowEnabled: Bool?

        public init(loggingEnabled: Bool? = nil, reportFlowEnabled: Bool? = nil) throws {
            guard loggingEnabled != nil || reportFlowEnabled != nil else {
                throw UniFi.Failure.invalidMutation
            }
            self.loggingEnabled = loggingEnabled
            self.reportFlowEnabled = reportFlowEnabled
        }
    }
}

extension UniFi {
    public enum MutationReview: Sendable {
        case createZone(siteID: UUID, proposed: Firewall.Zone.Draft)
        case updateZone(siteID: UUID, before: Firewall.Zone, proposed: Firewall.Zone.Draft)
        case deleteZone(siteID: UUID, before: Firewall.Zone)
        case patchPolicyTelemetry(siteID: UUID, before: Firewall.Policy, proposed: Firewall.Policy.TelemetryPatch)
        case createPolicy(siteID: UUID, proposed: Firewall.Policy.Draft)
        case deletePolicy(siteID: UUID, before: Firewall.Policy)
        case reorderPolicies(
            siteID: UUID,
            sourceZoneID: UUID,
            destinationZoneID: UUID,
            before: Firewall.Policy.Ordering,
            proposed: Firewall.Policy.Ordering
        )
        case createDNSPolicy(siteID: UUID, proposed: DNS.Draft)
        case updateDNSPolicy(siteID: UUID, before: DNS.Policy, proposed: DNS.Draft)
        case deleteDNSPolicy(siteID: UUID, before: DNS.Policy)
    }

    public protocol MutationApprover: Sendable {
        func approve(_ review: MutationReview) async throws
    }

    public struct Mutations: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover

        public func site(_ id: UUID) -> MutationSite {
            MutationSite(backend: backend, approver: approver, id: id)
        }
    }

    public struct MutationSite: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let id: UUID

        public var firewall: MutationFirewall {
            MutationFirewall(backend: backend, approver: approver, siteID: id)
        }

        public var dns: MutationDNS {
            MutationDNS(backend: backend, approver: approver, siteID: id)
        }
    }

    public struct MutationDNS: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let siteID: UUID

        public var policies: MutationDNSPolicies {
            MutationDNSPolicies(backend: backend, approver: approver, siteID: siteID)
        }
    }

    public struct MutationDNSPolicies: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let siteID: UUID
        private var base: String { "/sites/\(siteID.uuidString.lowercased())/dns/policies" }

        public func create(_ proposed: DNS.Draft) async throws -> DNS.Policy {
            try await authorize(.createDNSPolicy(siteID: siteID, proposed: proposed))
            return try await backend.write(.post, path: base, body: proposed, expectedStatus: 201)
        }

        /// PUT replaces the whole policy with `proposed`.
        public func update(_ id: UUID, to proposed: DNS.Draft) async throws -> DNS.Policy {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: DNS.Policy = try await backend.get(path)
            try await authorize(.updateDNSPolicy(siteID: siteID, before: before, proposed: proposed))
            return try await backend.write(.put, path: path, body: proposed, expectedStatus: 200)
        }

        public func delete(_ id: UUID) async throws {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: DNS.Policy = try await backend.get(path)
            try await authorize(.deleteDNSPolicy(siteID: siteID, before: before))
            try await backend.remove(path)
        }

        private func authorize(_ review: MutationReview) async throws {
            do {
                try await approver.approve(review)
            } catch {
                throw Failure.mutationNotApproved
            }
        }
    }

    public struct MutationFirewall: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let siteID: UUID

        public var zones: MutationZones {
            MutationZones(backend: backend, approver: approver, siteID: siteID)
        }

        public var policies: MutationPolicies {
            MutationPolicies(backend: backend, approver: approver, siteID: siteID)
        }
    }

    public struct MutationZones: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let siteID: UUID
        private var base: String { "/sites/\(siteID.uuidString.lowercased())/firewall/zones" }

        public func create(_ proposed: Firewall.Zone.Draft) async throws -> Firewall.Zone {
            try await authorize(.createZone(siteID: siteID, proposed: proposed))
            return try await backend.write(.post, path: base, body: proposed, expectedStatus: 201)
        }

        public func update(_ id: UUID, to proposed: Firewall.Zone.Draft) async throws -> Firewall.Zone {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: Firewall.Zone = try await backend.get(path)
            try await authorize(.updateZone(siteID: siteID, before: before, proposed: proposed))
            return try await backend.write(.put, path: path, body: proposed, expectedStatus: 200)
        }

        public func delete(_ id: UUID) async throws {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: Firewall.Zone = try await backend.get(path)
            try await authorize(.deleteZone(siteID: siteID, before: before))
            try await backend.remove(path)
        }

        private func authorize(_ review: MutationReview) async throws {
            do {
                try await approver.approve(review)
            } catch {
                throw Failure.mutationNotApproved
            }
        }
    }

    public struct MutationPolicies: Sendable {
        fileprivate let backend: Backend
        fileprivate let approver: any MutationApprover
        public let siteID: UUID
        private var base: String { "/sites/\(siteID.uuidString.lowercased())/firewall/policies" }

        public func patchTelemetry(
            _ id: UUID,
            to proposed: Firewall.Policy.TelemetryPatch,
            verifyBefore: @Sendable (Firewall.Policy) throws -> Void = { _ in }
        ) async throws -> Firewall.Policy {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: Firewall.Policy = try await backend.get(path)
            try verifyBefore(before)
            do {
                try await approver.approve(.patchPolicyTelemetry(siteID: siteID, before: before, proposed: proposed))
            } catch {
                throw Failure.mutationNotApproved
            }
            return try await backend.write(.patch, path: path, body: proposed, expectedStatus: 200)
        }

        public func create(_ proposed: Firewall.Policy.Draft) async throws -> Firewall.Policy {
            try await authorize(.createPolicy(siteID: siteID, proposed: proposed))
            return try await backend.write(.post, path: base, body: proposed, expectedStatus: 201)
        }

        /// Only user-defined policies can be deleted; UniFi's own are refused before approval.
        public func delete(_ id: UUID) async throws {
            let path = "\(base)/\(id.uuidString.lowercased())"
            let before: Firewall.Policy = try await backend.get(path)
            guard before.metadata.origin == "USER_DEFINED" else {
                throw Failure.invalidMutation
            }
            try await authorize(.deletePolicy(siteID: siteID, before: before))
            try await backend.remove(path)
        }

        /// Replaces the order of one zone pair's user-defined policies. `proposed` must hold
        /// exactly the policies the pair has now.
        public func reorder(
            source: UUID,
            destination: UUID,
            to proposed: Firewall.Policy.Ordering
        ) async throws -> Firewall.Policy.Ordering {
            let query = Firewall.Policy.Ordering.query(source: source, destination: destination)
            let reply: Firewall.Policy.OrderingEnvelope = try await backend.get("\(base)/ordering", query: query)
            let before = reply.orderedFirewallPolicyIds
            let current = before.beforeSystemDefined + before.afterSystemDefined
            let next = proposed.beforeSystemDefined + proposed.afterSystemDefined
            guard Set(current) == Set(next), next.count == current.count else {
                throw Failure.invalidMutation
            }
            try await authorize(.reorderPolicies(
                siteID: siteID,
                sourceZoneID: source,
                destinationZoneID: destination,
                before: before,
                proposed: proposed
            ))
            let written: Firewall.Policy.OrderingEnvelope = try await backend.write(
                .put,
                path: "\(base)/ordering",
                body: Firewall.Policy.OrderingEnvelope(orderedFirewallPolicyIds: proposed),
                expectedStatus: 200,
                query: query
            )
            return written.orderedFirewallPolicyIds
        }

        private func authorize(_ review: MutationReview) async throws {
            do {
                try await approver.approve(review)
            } catch {
                throw Failure.mutationNotApproved
            }
        }
    }
}

extension UniFi.Client {
    /// The host must supply an authentic, out-of-band approval implementation.
    /// This is not a security boundary against code able to inject its own approver.
    public func mutations(approvedBy approver: any UniFi.MutationApprover) -> UniFi.Mutations {
        UniFi.Mutations(backend: backend, approver: approver)
    }
}
