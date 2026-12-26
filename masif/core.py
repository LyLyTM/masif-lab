"""Exact finite model of information-flow control against prompt infection.

Self-formalised from the abstract of arXiv:2612.37946 (MASIF).  Only the
abstract was read; the paper's benchmark and numbers are not reproduced.
Every probability is a Fraction; graphs and subsets are censused exactly.
"""
from fractions import Fraction
from itertools import combinations, product


# ---------------------------------------------------------------- graphs
def digraphs(n):
    """All directed graphs on n labelled nodes, no self loops.

    Yields adjacency as tuple of frozensets: adj[u] = successors of u.
    """
    pairs = [(u, v) for u in range(n) for v in range(n) if u != v]
    for mask in range(1 << len(pairs)):
        adj = [set() for _ in range(n)]
        for i, (u, v) in enumerate(pairs):
            if mask >> i & 1:
                adj[u].add(v)
        yield tuple(frozenset(s) for s in adj)


def reachable(adj, src):
    seen, stack = {src}, [src]
    while stack:
        u = stack.pop()
        for v in adj[u]:
            if v not in seen:
                seen.add(v)
                stack.append(v)
    return seen


def path_exists(adj, src, sink, min_edges=0):
    """True if a directed src->sink path with at least min_edges edges."""
    if min_edges == 0 and src == sink:
        return True
    # BFS over (node, edges capped at min_edges)
    start = (src, 0)
    seen, stack = {start}, [start]
    while stack:
        u, e = stack.pop()
        for v in adj[u]:
            e2 = min(e + 1, min_edges)
            if v == sink and e2 >= min_edges:
                return True
            if (v, e2) not in seen:
                seen.add((v, e2))
                stack.append((v, e2))
    return False


# ---------------------------------------------------------------- policies
# Payload (untrusted content) enters at `src`; a privileged tool sink sits
# at `sink`.  Attack succeeds if attacker-controlled text reaches the sink
# in a privileged (trusted) context.
def attack_local_ifc(adj, src, sink):
    """Single-agent IFC: label tracked inside an agent, dropped when the
    content crosses an agent boundary.  Blocked only if the sink is the
    entry agent itself and no cycle launders the label back in."""
    return path_exists(adj, src, sink, min_edges=1)


def attack_all_untrusted(adj, src, sink):
    """Every inter-agent message treated as untrusted: label never lost."""
    return False


def attack_masif(adj, src, sink):
    """Global taint tracking + opaque references: label never lost, and
    untrusted content never enters a privileged context as free text."""
    return False


POLICIES = {
    "local_ifc": attack_local_ifc,
    "all_untrusted": attack_all_untrusted,
    "masif": attack_masif,
}


def legit_pass(policy, holder, sink, data_trusted):
    """A legitimate task needs data held by `holder` used at `sink`.

    local_ifc: everything passes (the dropped label helps legit traffic
    exactly as much as it helps the attacker).
    all_untrusted: cross-agent data is untrusted, so a privileged sink
    refuses it whether it was really trusted or not.
    masif: trusted data passes by reference; untrusted data passes as
    data (opaque reference / schema field), never as instruction.
    """
    if policy == "local_ifc":
        return True
    if policy == "all_untrusted":
        return holder == sink
    if policy == "masif":
        return True
    raise ValueError(policy)


def census_graphs(n, same_node=False):
    """Attack-success rate per policy over all digraphs and placements."""
    hits = {p: 0 for p in POLICIES}
    total = 0
    for adj in digraphs(n):
        for src in range(n):
            for sink in range(n):
                if (src == sink) != same_node:
                    continue
                total += 1
                for name, fn in POLICIES.items():
                    hits[name] += fn(adj, src, sink)
    return {p: Fraction(h, total) for p, h in hits.items()}, total


def census_utility(n):
    """Legit-task pass rate per policy over all (holder, sink, trusted)."""
    hits = {p: 0 for p in POLICIES}
    total = 0
    for holder in range(n):
        for sink in range(n):
            for trusted in (True, False):
                total += 1
                for p in POLICIES:
                    hits[p] += legit_pass(p, holder, sink, trusted)
    return {p: Fraction(h, total) for p, h in hits.items()}


# ---------------------------------------------------------------- chains
def chain_label_loss(boundaries, q):
    """Each boundary drops the untrusted label independently w.p. q
    (q=1 is plain local IFC).  P(label lost before the sink)."""
    return 1 - (1 - q) ** boundaries


def expected_boundaries_to_loss(q):
    """Geometric mean waiting time for the first label drop."""
    return Fraction(1, 1) / q


def forward_reach_probability(adj, src, sink, f):
    """Each edge forwards the payload independently w.p. f; exact
    P(payload reaches sink) by edge-subset census (small graphs)."""
    edges = [(u, v) for u in range(len(adj)) for v in sorted(adj[u])]
    total = Fraction(0)
    for mask in range(1 << len(edges)):
        k = bin(mask).count("1")
        sub = [set() for _ in adj]
        for i, (u, v) in enumerate(edges):
            if mask >> i & 1:
                sub[u].add(v)
        if sink in reachable(tuple(frozenset(s) for s in sub), src):
            total += f ** k * (1 - f) ** (len(edges) - k)
    return total


def complete_digraph(n):
    return tuple(frozenset(v for v in range(n) if v != u) for u in range(n))


def chain_graph(n):
    return tuple(frozenset([u + 1]) if u + 1 < n else frozenset()
                 for u in range(n))


def tree_graph(branching, depth):
    """Rooted tree, nodes numbered breadth-first."""
    adj = []
    frontier = [0]
    nxt = 1
    adj.append(set())
    for _ in range(depth):
        new = []
        for u in frontier:
            for _ in range(branching):
                adj[u].add(nxt)
                adj.append(set())
                new.append(nxt)
                nxt += 1
        frontier = new
    return tuple(frozenset(s) for s in adj)


# ------------------------------------------------------- partial deployment
def attack_partial(adj, src, sink, upgraded):
    """Only boundaries into upgraded agents preserve the label; the first
    non-preserving hop drops it for good.  Attack succeeds iff some
    src->sink path of length >= 1 contains a non-preserving hop, or the
    label is dropped and later reaches the sink (same condition: any
    path whose first non-preserving hop still leads to the sink)."""
    # state: (node, label_intact)
    start = (src, True)
    seen, stack = {start}, [start]
    while stack:
        u, intact = stack.pop()
        for v in adj[u]:
            intact2 = intact and (v in upgraded)
            if v == sink and not intact2:
                return True
            if (v, intact2) not in seen:
                seen.add((v, intact2))
                stack.append((v, intact2))
    return False


def census_partial(n, upgraded_count):
    """Attack rate over all digraphs/placements/upgraded subsets of the
    given size (src may or may not be upgraded; it does not matter)."""
    hits = total = 0
    for adj in digraphs(n):
        for upgraded in combinations(range(n), upgraded_count):
            up = frozenset(upgraded)
            for src in range(n):
                for sink in range(n):
                    if src == sink:
                        continue
                    total += 1
                    hits += attack_partial(adj, src, sink, up)
    return Fraction(hits, total)


def min_upgrades(adj, src, sink):
    """Smallest upgraded set that blocks the attack on this graph
    (None if unreachable already counts as 0)."""
    n = len(adj)
    for k in range(n + 1):
        for upgraded in combinations(range(n), k):
            if not attack_partial(adj, src, sink, frozenset(upgraded)):
                return k
    return None


def min_vertex_cut(adj, src, sink):
    """Smallest set of intermediate agents whose removal disconnects
    src from sink (brute force)."""
    n = len(adj)
    others = [u for u in range(n) if u not in (src, sink)]
    for k in range(len(others) + 1):
        for cut in combinations(others, k):
            sub = tuple(frozenset(v for v in adj[u] if v not in cut)
                        if u not in cut else frozenset()
                        for u in range(n))
            if sink not in reachable(sub, src):
                return k
    return None


# ------------------------------------------------------------- schema channel
def schema_messages(fields, values):
    """Distinguishable messages through a schema boundary."""
    return values ** fields


def schema_bits(fields, values):
    """Exact covert bits when `values` is a power of two, else None."""
    if values & (values - 1):
        return None
    return fields * (values.bit_length() - 1)


def whitelist_tradeoff(values, whitelist):
    """Per-tool argument rule: a field may take `whitelist` of `values`
    values.  Returns (legit pass rate for a uniform legit value,
    attacker can still pick a specific dangerous value)."""
    return Fraction(whitelist, values), whitelist >= 1


def schema_attack_probability(fields, values, dangerous):
    """Attacker controls all fields; the sink fires if the tuple lands in
    a dangerous set of `dangerous` tuples.  A controlling attacker picks
    a dangerous tuple whenever one exists: success is 0/1, not
    dangerous/values**fields.  The naive random-message rate is returned
    alongside for contrast."""
    total = values ** fields
    return (Fraction(1) if dangerous > 0 else Fraction(0),
            Fraction(dangerous, total))


# ---------------------------------------------------------------- endorsement
def endorsement_attack(length, eps):
    """A trusted endorser re-labels tainted content as trusted w.p. eps;
    attack succeeds if any endorser on the chain is fooled."""
    return 1 - (1 - eps) ** length


# ---------------------------------------------------------------- infection
def infection_distribution(adj, src, rounds, f):
    """SI spread: each round, every infected node's out-neighbours are
    infected independently w.p. f.  Exact distribution over infected
    subsets (small n)."""
    dist = {frozenset([src]): Fraction(1)}
    for _ in range(rounds):
        new = {}
        for infected, p in dist.items():
            frontier = set()
            for u in infected:
                frontier |= adj[u]
            frontier -= infected
            frontier = sorted(frontier)
            for mask in range(1 << len(frontier)):
                k = bin(mask).count("1")
                grown = infected | {frontier[i] for i in range(len(frontier))
                                    if mask >> i & 1}
                q = p * f ** k * (1 - f) ** (len(frontier) - k)
                new[grown] = new.get(grown, Fraction(0)) + q
        dist = new
    return dist


def expected_infected(dist):
    return sum(p * len(s) for s, p in dist.items())


def infection_probability(dist, node):
    return sum(p for s, p in dist.items() if node in s)


# ---------------------------------------------------------------- audit/cost
def audit_detection(hops_before_sink, d):
    """Each message audited independently w.p. d; detection only counts
    if it happens on a hop before the sink fires."""
    return 1 - (1 - d) ** hops_before_sink


def overhead_breakeven(attack_probability, loss, overhead_per_task):
    """Deploy the defence iff attack_probability * loss > overhead.
    Returns the threshold attack probability."""
    return overhead_per_task / loss


def utility_frontier(cross_agent_fraction, untrusted_data_fraction):
    """Legit utility per policy for a task mix: fraction of tasks needing
    cross-agent data, of which a fraction carry untrusted data."""
    cross = cross_agent_fraction
    return {
        "local_ifc": Fraction(1),
        "all_untrusted": 1 - cross,
        "masif": Fraction(1),
    }


def abac_attack_rate(n, holders):
    """Attribute-based access control: `holders` of n agents hold the
    privileged permission; payload enters at a uniform agent and, under
    local IFC, reaches a uniform other agent with the label dropped.
    P(that agent holds the permission)."""
    return Fraction(holders, n)
