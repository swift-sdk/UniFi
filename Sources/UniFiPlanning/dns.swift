import UniFi
import Foundation

extension UniFiPlanning {
    /// Routes whole zones to one IPv4 address: per zone an A record for the apex and one for `*.zone`.
    /// The wildcard does not answer the apex, so both are needed. Explicit records override the
    /// wildcard, so other A records inside a zone are deleted unless listed in `keep`.
    /// Policies outside the zones are never touched.
    public struct DNSRoute: Sendable, Equatable {
        public let zones: [String]
        public let address: String
        public let ttl_seconds: Int
        public let keep: Set<String>

        public init(zones: [String], address: String, ttl_seconds: Int = 0, keep: Set<String> = []) throws {
            let zones = zones.map { $0.lowercased() }
            let keep = Set(keep.map { $0.lowercased() })
            let labels = zones.map { $0.split(separator: ".", omittingEmptySubsequences: false) }
            guard
                !zones.isEmpty,
                Set(zones).count == zones.count,
                labels.allSatisfy({ $0.count >= 2 && $0.allSatisfy { !$0.isEmpty && !$0.contains("*") } }),
                !zones.contains(where: { zone in zones.contains { zone.hasSuffix("." + $0) } }),
                Self.ipv4(address),
                (0...86_400).contains(ttl_seconds)
            else {
                throw Failure.invalid_change
            }
            self.zones = zones
            self.address = address
            self.ttl_seconds = ttl_seconds
            self.keep = keep
        }

        public func zone(of domain: String) -> String? {
            let domain = domain.lowercased()
            return zones.first { domain == $0 || domain.hasSuffix("." + $0) }
        }

        static func ipv4(_ value: String) -> Bool {
            let parts = value.split(separator: ".", omittingEmptySubsequences: false)
            return parts.count == 4 && parts.allSatisfy { part in
                part.count <= 3 && part.allSatisfy(\.isASCII) && Int(part).map { (0...255).contains($0) } == true
            }
        }
    }

    public struct DNSPlan: Sendable, Equatable {
        public enum Step: Sendable, Equatable {
            case create(UniFi.DNS.Draft)
            case update(UniFi.DNS.Policy, to: UniFi.DNS.Draft)
            case delete(UniFi.DNS.Policy)
            case unchanged(UniFi.DNS.Policy)
            case kept(UniFi.DNS.Policy)

            public var mutates: Bool {
                switch self {
                case .create, .update, .delete: true
                case .unchanged, .kept: false
                }
            }

            public var domain: String {
                switch self {
                case .create(let draft), .update(_, let draft): draft.record.domain
                case .delete(let policy), .unchanged(let policy), .kept(let policy): policy.record.domain
                }
            }
        }

        public enum Conflict: Error, Sendable, Equatable {
            /// A non-A record inside a zone that would compete with the routed A records.
            case competing(UniFi.DNS.Policy)
        }

        public let route: DNSRoute
        /// Creates and updates come before deletes, so a zone is never left without an answer.
        public let steps: [Step]

        public var mutations: [Step] { steps.filter(\.mutates) }

        public static func prepare(_ route: DNSRoute, current: [UniFi.DNS.Policy]) throws -> Self {
            var establish: [Step] = []
            var retire: [Step] = []
            var settled: [Step] = []
            let scoped = current.filter { route.zone(of: $0.record.domain) != nil }

            for policy in scoped {
                switch policy.record {
                case .a, .mx, .txt, .srv:
                    continue
                case .aaaa, .cname, .forwardDomain:
                    if !route.keep.contains(policy.record.domain.lowercased()) {
                        throw Conflict.competing(policy)
                    }
                }
            }

            var claimed = Set<UUID>()
            for zone in route.zones {
                for domain in [zone, "*." + zone] {
                    let desired = try UniFi.DNS.Draft(
                        .a(domain: domain, ipv4Address: route.address, ttlSeconds: route.ttl_seconds)
                    )
                    let existing = scoped
                        .filter { $0.record.kind == .a && $0.record.domain.lowercased() == domain }
                        .sorted { (try? $0.draft) == desired && (try? $1.draft) != desired }
                    guard let first = existing.first else {
                        establish.append(.create(desired))
                        continue
                    }
                    claimed.insert(first.id)
                    if (try? first.draft) == desired {
                        settled.append(.unchanged(first))
                    } else {
                        establish.append(.update(first, to: desired))
                    }
                }
            }

            for policy in scoped where !claimed.contains(policy.id) {
                if route.keep.contains(policy.record.domain.lowercased()) || policy.record.kind != .a {
                    settled.append(.kept(policy))
                } else {
                    retire.append(.delete(policy))
                }
            }

            let order: (Step, Step) -> Bool = { $0.domain < $1.domain }
            return Self(
                route: route,
                steps: establish.sorted(by: order) + retire.sorted(by: order) + settled.sorted(by: order)
            )
        }
    }

    /// Thrown when a step fails after earlier steps succeeded. The API is not transactional;
    /// planning again from the current state recovers.
    public struct DNSPartialApply: Error, Sendable {
        public let applied: [DNSPlan.Step]
        public let failed: DNSPlan.Step
        public let underlying: any Error
    }

    public struct DNSWriter: Sendable {
        private let client: UniFi.Client
        private let approver: any UniFi.MutationApprover

        public init(client: UniFi.Client, approvedBy approver: any UniFi.MutationApprover) {
            self.client = client
            self.approver = approver
        }

        public func current(site_id: UUID) async throws -> [UniFi.DNS.Policy] {
            let api = client.network.site(site_id).dns.policies
            var policies: [UniFi.DNS.Policy] = []
            while true {
                let page = try await api.list(page: try .init(offset: policies.count, limit: 200))
                policies += page.data
                if page.data.isEmpty || policies.count >= page.totalCount {
                    return policies
                }
            }
        }

        /// Applies the mutating steps in order, rechecking each target first, then re-reads the
        /// whole table and requires a fresh plan with no mutations left.
        @discardableResult
        public func apply(_ plan: DNSPlan, site_id: UUID) async throws -> DNSPlan {
            let read = client.network.site(site_id).dns.policies
            let write = client.mutations(approvedBy: approver).site(site_id).dns.policies
            var applied: [DNSPlan.Step] = []
            for step in plan.mutations {
                do {
                    switch step {
                    case .create(let draft):
                        _ = try await write.create(draft)
                    case .update(let before, let draft):
                        guard try await read.get(before.id) == before else { throw Failure.stale_snapshot }
                        _ = try await write.update(before.id, to: draft)
                    case .delete(let before):
                        guard try await read.get(before.id) == before else { throw Failure.stale_snapshot }
                        try await write.delete(before.id)
                    case .unchanged, .kept:
                        continue
                    }
                } catch {
                    throw DNSPartialApply(applied: applied, failed: step, underlying: error)
                }
                applied.append(step)
            }
            let after = try DNSPlan.prepare(plan.route, current: try await current(site_id: site_id))
            guard after.mutations.isEmpty else { throw Failure.verification_failed }
            return after
        }
    }
}
