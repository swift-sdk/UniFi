import Arguments
import Foundation
import UniFi
import UniFiPlanning

enum DNSRouteFailure: Error, LocalizedError {
    case invalidRoute
    case competing(UniFi.DNS.Policy)
    case partial(UniFiPlanning.DNSPartialApply)

    var errorDescription: String? {
        switch self {
        case .invalidRoute:
            return "Invalid route. Give distinct, non-nested zones like hondenmeesters.lan (no '*'), an IPv4 --to address and a --ttl within 0...86400."
        case .competing(let policy):
            return "\(policy.record.domain) has a \(policy.record.kind.rawValue) policy that would compete with the routed A records. Remove it or pass --keep \(policy.record.domain)."
        case .partial(let partial):
            return "Stopped at \(DNSRouteCommand.describe(partial.failed)) after \(partial.applied.count) applied change(s): \(partial.underlying). Re-run to plan from the current state."
        }
    }
}

enum DNSRouteCommand: RunnableArgumentCommand {
    static let name = "route"

    static func components() throws -> [CommandComponentLowerable] {
        let base: [CommandComponentLowerable] = [
            about("Route whole zones (apex and every subdomain) to one IPv4 address with an apex and a wildcard A record per zone. Other A records inside the zones are deleted; everything outside them is untouched. Dry run unless --apply is given."),
            opt(
                "zone",
                as: String.self,
                take: .repeating,
                help: "Zone such as hondenmeesters.lan; repeat for several."
            ),
            opt(
                "to",
                as: String.self,
                help: "IPv4 address the zones resolve to."
            ),
            opt(
                "ttl",
                as: Int.self,
                help: "TTL in seconds for the routed records (default 0, as the Network UI sets)."
            ),
            opt(
                "keep",
                as: String.self,
                take: .repeating,
                help: "Domain inside a zone to leave untouched; repeatable."
            ),
            flag(
                "apply",
                negation: .none,
                help: "Perform the changes. Without it, only show the plan."
            ),
        ]
        return base + CLIOptions.site()
    }

    static func run(_ invocation: ParsedInvocation) async throws {
        let route: UniFiPlanning.DNSRoute
        do {
            route = try UniFiPlanning.DNSRoute(
                zones: try invocation.values("zone", as: String.self),
                address: try invocation.value("to", as: String.self) ?? "",
                ttl_seconds: try invocation.value("ttl", as: Int.self) ?? 0,
                keep: Set(try invocation.values("keep", as: String.self))
            )
        } catch UniFiPlanning.Failure.invalid_change {
            throw DNSRouteFailure.invalidRoute
        }
        let apply = try invocation.flag("apply")
        let context = try CLIContext(invocation)
        let site = try await context.site(invocation)
        let writer = UniFiPlanning.DNSWriter(client: context.client, approvedBy: CLIApprover())

        let plan: UniFiPlanning.DNSPlan
        do {
            plan = try UniFiPlanning.DNSPlan.prepare(route, current: try await writer.current(site_id: site.id))
        } catch UniFiPlanning.DNSPlan.Conflict.competing(let policy) {
            throw DNSRouteFailure.competing(policy)
        }

        printTable(["CHANGE", "DOMAIN", "FROM", "TO"], plan.steps.map(row))

        let pending = plan.mutations
        guard !pending.isEmpty else {
            print("\nNothing to change.")
            return
        }
        guard apply else {
            print("\nDry run: \(pending.count) change(s). Re-run with --apply to perform them.")
            return
        }
        do {
            try await writer.apply(plan, site_id: site.id)
        } catch let partial as UniFiPlanning.DNSPartialApply {
            throw DNSRouteFailure.partial(partial)
        }
        print("\nApplied \(pending.count) change(s); the table now matches the route.")
    }

    static func target(_ record: UniFi.DNS.Record) -> String {
        switch record {
        case .a(_, let address, let ttl): "\(address) ttl \(ttl)"
        case .aaaa(_, let address, _): address
        case .cname(_, let target, _): target
        case .mx(_, let server, _): server
        case .txt(_, let text): text
        case .srv(_, _, _, let server, _, _, _): server
        case .forwardDomain(_, let address): "-> \(address)"
        }
    }

    static func row(_ step: UniFiPlanning.DNSPlan.Step) -> [String] {
        switch step {
        case .create(let draft):
            ["create", draft.record.domain, "-", target(draft.record)]
        case .update(let before, let draft):
            ["update", draft.record.domain, target(before.record) + (before.enabled ? "" : " (off)"), target(draft.record)]
        case .delete(let policy):
            ["delete", policy.record.domain, target(policy.record) + (policy.enabled ? "" : " (off)"), "(wildcard)"]
        case .unchanged(let policy):
            ["ok", policy.record.domain, target(policy.record), "-"]
        case .kept(let policy):
            ["keep", policy.record.domain, target(policy.record), "-"]
        }
    }

    static func describe(_ step: UniFiPlanning.DNSPlan.Step) -> String {
        row(step).prefix(2).joined(separator: " ")
    }
}
