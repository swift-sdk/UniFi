import Arguments
import Foundation
import UniFi

enum PolicyFailure: Error, LocalizedError {
    case unknownZone(String, [String])
    case invalidAction(String)
    case invalidProtocol(String)
    case invalidState(String)
    case invalidDraft
    case exists(String)
    case notFound(String)
    case ambiguous(String, Int)
    case notUserDefined(String)
    case notPlaced(UUID)
    case anchorNotInPair(String)

    var errorDescription: String? {
        switch self {
        case .unknownZone(let name, let known):
            return "No firewall zone named '\(name)'. Zones: \(known.joined(separator: ", "))."
        case .invalidAction(let value):
            return "Invalid --action '\(value)'. Use allow or block."
        case .invalidProtocol(let value):
            return "Invalid --protocol '\(value)'. Use tcp or udp (omit for any)."
        case .invalidState(let value):
            return "Invalid --state '\(value)'. Use new, invalid, established or related."
        case .invalidDraft:
            return "Invalid policy: a name, IPv4 addresses or subnets (a.b.c.d or a.b.c.d/n), ports 1-65535, no duplicates; addresses need IPv4 (the default)."
        case .exists(let name):
            return "A user-defined policy named '\(name)' already exists. Nothing to do; remove it first to change it."
        case .notFound(let name):
            return "No policy named '\(name)'."
        case .ambiguous(let name, let count):
            return "\(count) policies are named '\(name)'. Rename them in the UI first."
        case .notUserDefined(let name):
            return "Refusing to remove '\(name)': only USER_DEFINED policies can be removed."
        case .anchorNotInPair(let name):
            return "--after '\(name)': no user-defined policy of that name in this source/destination zone pair."
        case .notPlaced(let id):
            return "Created policy \(id.uuidString.lowercased()) but it is not in its zone pair's ordering; check `unifi policies`."
        }
    }
}

/// `unifi policy add|remove`: user-defined firewall policies. Dry run unless --apply.
enum PolicyCommand: ArgumentCommand {
    static let name = "policy"

    static var children: [ArgumentCommandType] { [PolicyAddCommand.self, PolicyRemoveCommand.self] }

    static func components() throws -> [CommandComponentLowerable] {
        [about("Add or remove user-defined firewall policies. Dry run unless --apply is given.")]
    }

    static func zone(named name: String, in zones: [UniFi.Firewall.Zone]) throws -> UniFi.Firewall.Zone {
        guard let zone = zones.first(where: { $0.name.lowercased() == name.lowercased() }) else {
            throw PolicyFailure.unknownZone(name, zones.map(\.name).sorted())
        }
        return zone
    }

    /// Policies matching `name` exactly, refusing duplicates.
    static func named(_ name: String, in policies: [UniFi.Firewall.Policy]) throws -> UniFi.Firewall.Policy? {
        let matches = policies.filter { $0.name == name }
        guard matches.count <= 1 else { throw PolicyFailure.ambiguous(name, matches.count) }
        return matches.first
    }
}

enum PolicyAddCommand: RunnableArgumentCommand {
    static let name = "add"

    static func components() throws -> [CommandComponentLowerable] {
        let base: [CommandComponentLowerable] = [
            about("Create a user-defined firewall policy and place it first in its source/destination zone pair (or directly after --after), so it is evaluated before the pair's later user-defined policies and UniFi's defaults. Put an allow in first and its block --after it, so the block never stands alone. Dry run unless --apply is given."),
            opt("name", as: String.self, help: "Policy name (must not exist yet)."),
            opt("action", as: String.self, help: "allow or block."),
            opt("from", as: String.self, help: "Source zone name, e.g. Vpn."),
            opt("from-ip", as: String.self, take: .repeating, help: "Source IPv4 address or subnet; repeatable. Omit for the whole zone."),
            opt("to", as: String.self, help: "Destination zone name, e.g. Internal."),
            opt("to-ip", as: String.self, take: .repeating, help: "Destination IPv4 address or subnet; repeatable. Omit for the whole zone."),
            opt("port", as: Int.self, take: .repeating, help: "Destination port; repeatable. Omit for every port."),
            opt("protocol", as: String.self, help: "tcp or udp. Omit for any protocol."),
            opt("state", as: String.self, take: .repeating, help: "Connection state to match: new, invalid, established, related; repeatable. Omit for all. Blocks normally take new and invalid, so replies to allowed traffic still pass."),
            opt("after", as: String.self, help: "Place it directly after this policy (exact name, same zone pair) instead of first."),
            flag("no-return", negation: .none, help: "Allow only: do not let UniFi add the mirrored return-traffic policy."),
            flag("log", negation: .none, help: "Enable syslog logging for the policy."),
            flag("apply", negation: .none, help: "Create it. Without it, only show the request."),
        ]
        return base + CLIOptions.site()
    }

    static func run(_ invocation: ParsedInvocation) async throws {
        let name = try invocation.value("name", as: String.self) ?? ""
        let actionRaw = (try invocation.value("action", as: String.self) ?? "").lowercased()
        let fromName = try invocation.value("from", as: String.self) ?? ""
        let toName = try invocation.value("to", as: String.self) ?? ""
        let fromIPs = try invocation.values("from-ip", as: String.self)
        let toIPs = try invocation.values("to-ip", as: String.self)
        let ports = try invocation.values("port", as: Int.self)
        let protocolRaw = try invocation.value("protocol", as: String.self)?.lowercased()
        let stateRaw = try invocation.values("state", as: String.self)
        let apply = try invocation.flag("apply")
        let afterName = try invocation.value("after", as: String.self)

        var action: UniFi.Firewall.Policy.Draft.Action
        switch actionRaw {
        case "allow": action = .allow(returnTraffic: !(try invocation.flag("no-return")))
        case "block": action = .block
        default: throw PolicyFailure.invalidAction(actionRaw)
        }
        let transport: UniFi.Firewall.Policy.Draft.TransportProtocol?
        switch protocolRaw {
        case nil: transport = nil
        case "tcp": transport = .tcp
        case "udp": transport = .udp
        case let other?: throw PolicyFailure.invalidProtocol(other)
        }
        let states = try stateRaw.map { raw in
            guard let state = UniFi.Firewall.Policy.Draft.ConnectionState(rawValue: raw.uppercased()) else {
                throw PolicyFailure.invalidState(raw)
            }
            return state
        }

        let context = try CLIContext(invocation)
        let site = try await context.site(invocation)
        let zones = try await collect { try await site.firewall.zones.list(page: $0) }
        let policies = try await collect { try await site.firewall.policies.list(page: $0) }
        let source = try PolicyCommand.zone(named: fromName, in: zones)
        let destination = try PolicyCommand.zone(named: toName, in: zones)
        // UniFi refuses a derived return policy towards the gateway itself or the internet (HTTP 400);
        // the system policies Gateway/External → <zone> already carry those replies.
        if case .allow(true) = action, ["gateway", "external"].contains(destination.name.lowercased()) {
            action = .allow(returnTraffic: false)
            print("Note: no return-traffic policy towards \(destination.name); UniFi rejects one there and its own policies carry the replies.")
        }

        let draft: UniFi.Firewall.Policy.Draft
        do {
            draft = try UniFi.Firewall.Policy.Draft(
                name: name,
                action: action,
                source: try .init(zoneID: source.id, addresses: fromIPs),
                destination: try .init(zoneID: destination.id, addresses: toIPs, ports: ports),
                transport: transport,
                states: states,
                loggingEnabled: try invocation.flag("log")
            )
        } catch UniFi.Failure.invalidMutation {
            throw PolicyFailure.invalidDraft
        }
        if let existing = try PolicyCommand.named(draft.name, in: policies) {
            guard existing.metadata.origin == "USER_DEFINED" else { throw PolicyFailure.notUserDefined(existing.name) }
            throw PolicyFailure.exists(existing.name)
        }

        let ordering = try await site.firewall.policies.ordering(source: source.id, destination: destination.id)
        let pair = ordering.beforeSystemDefined + ordering.afterSystemDefined
        let names = Dictionary(policies.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        var anchor: UUID?
        if let afterName {
            guard let found = pair.first(where: { names[$0] == afterName }) else {
                throw PolicyFailure.anchorNotInPair(afterName)
            }
            anchor = found
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        print("\(draft.name): \(source.name) -> \(destination.name). User-defined order of the pair after the change:")
        if anchor == nil { print("  NEW   \(draft.name)") }
        for id in pair {
            print("        \(names[id] ?? id.short)")
            if id == anchor { print("  NEW   \(draft.name)") }
        }
        print(String(decoding: try encoder.encode(draft), as: UTF8.self))

        guard apply else {
            print("\nDry run. Re-run with --apply to create it.")
            return
        }

        let mutations = context.client.mutations(approvedBy: CLIApprover()).site(site.id).firewall.policies
        let created = try await mutations.create(draft)
        let current = try await site.firewall.policies.ordering(source: source.id, destination: destination.id)
        guard (current.beforeSystemDefined + current.afterSystemDefined).contains(created.id) else {
            throw PolicyFailure.notPlaced(created.id)
        }
        let initial = current.beforeSystemDefined + current.afterSystemDefined
        print("\nUniFi placed it at position \((initial.firstIndex(of: created.id) ?? 0) + 1) of \(initial.count) in the pair.")
        let target = try anchor.map { try current.placing(created.id, after: $0) } ?? current.placingFirst(created.id)
        if target != current {
            let placed = try await mutations.reorder(source: source.id, destination: destination.id, to: target)
            guard placed == target else { throw PolicyFailure.notPlaced(created.id) }
        }
        let observed = try await site.firewall.policies.get(created.id)
        print("\ncreated  \(observed.name)  \(observed.action.type)  index \(observed.index)  \(observed.id.uuidString.lowercased())")
    }
}

enum PolicyRemoveCommand: RunnableArgumentCommand {
    static let name = "remove"

    static func components() throws -> [CommandComponentLowerable] {
        let base: [CommandComponentLowerable] = [
            about("Delete a user-defined firewall policy by its exact name. Dry run unless --apply is given."),
            opt("name", as: String.self, help: "Exact policy name."),
            flag("apply", negation: .none, help: "Delete it. Without it, only show what would go."),
        ]
        return base + CLIOptions.site()
    }

    static func run(_ invocation: ParsedInvocation) async throws {
        let name = try invocation.value("name", as: String.self) ?? ""
        let apply = try invocation.flag("apply")
        let context = try CLIContext(invocation)
        let site = try await context.site(invocation)
        let policies = try await collect { try await site.firewall.policies.list(page: $0) }
        guard let policy = try PolicyCommand.named(name, in: policies) else {
            throw PolicyFailure.notFound(name)
        }
        guard policy.metadata.origin == "USER_DEFINED" else { throw PolicyFailure.notUserDefined(policy.name) }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let raw = try await context.client.network.raw(
            "/sites/\(site.id.uuidString.lowercased())/firewall/policies/\(policy.id.uuidString.lowercased())"
        )
        print("remove  \(policy.name)  \(policy.action.type)  index \(policy.index)  \(policy.id.uuidString.lowercased())")
        print(String(decoding: raw, as: UTF8.self))
        guard apply else {
            print("\nDry run. Re-run with --apply to delete it. The JSON above is the full policy, to recreate it if needed.")
            return
        }
        try await context.client.mutations(approvedBy: CLIApprover()).site(site.id).firewall.policies.delete(policy.id)
        let remaining = try await collect { try await site.firewall.policies.list(page: $0) }
        guard !remaining.contains(where: { $0.id == policy.id }) else {
            throw PolicyFailure.notFound(name)
        }
        print("\nremoved  \(policy.name)")
    }
}
