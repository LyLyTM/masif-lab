"""Print the ten exact tables of masif-lab.  Standard library only."""
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from masif.core import (  # noqa: E402
    abac_attack_rate, audit_detection, census_graphs, census_partial,
    census_utility, chain_graph, chain_label_loss, complete_digraph,
    endorsement_attack, expected_boundaries_to_loss, expected_infected,
    forward_reach_probability, infection_distribution, infection_probability,
    min_upgrades, min_vertex_cut, overhead_breakeven, schema_attack_probability,
    schema_bits, schema_messages, tree_graph, utility_frontier,
    whitelist_tradeoff,
)

F = Fraction


def show(title, rows):
    print(f"\n== {title}")
    for row in rows:
        print("  " + "  ".join(str(x) for x in row))


def dec(x):
    return f"{float(x):.4f}"


# 1. census over all digraphs
rows = []
for n in (3, 4):
    rates, total = census_graphs(n)
    same, _ = census_graphs(n, same_node=True)
    rows.append((f"n={n} src!=sink ({total} placements)",
                 *(f"{p}={dec(rates[p])}" for p in rates)))
    rows.append((f"n={n} src==sink",
                 *(f"{p}={dec(same[p])}" for p in same)))
    util = census_utility(n)
    rows.append((f"n={n} legit utility",
                 *(f"{p}={dec(util[p])}" for p in util)))
show("1. Census digraphs: attack success / legit utility", rows)

# 2. chain of boundaries, local IFC (q=1) vs partial label drop
rows = []
for length in range(1, 9):
    rows.append((f"L={length}",
                 f"q=1:{dec(chain_label_loss(length, F(1)))}",
                 f"q=1/2:{dec(chain_label_loss(length, F(1, 2)))}",
                 f"q=1/4:{dec(chain_label_loss(length, F(1, 4)))}",
                 f"q=1/10:{dec(chain_label_loss(length, F(1, 10)))}"))
rows.append(("expected boundaries to loss",
             *(f"q={q}:{expected_boundaries_to_loss(q)}"
               for q in (F(1, 2), F(1, 4), F(1, 10)))))
show("2. Chain: P(untrusted label lost before sink)", rows)

# 3. forwarding probability: chain vs complete vs tree
rows = []
for f in (F(1, 2), F(3, 4), F(9, 10)):
    chain = forward_reach_probability(chain_graph(5), 0, 4, f)
    comp = forward_reach_probability(complete_digraph(5), 0, 4, f)
    tree = tree_graph(2, 3)
    leaves = [u for u in range(len(tree)) if not tree[u]]
    tree_any = forward_reach_probability(tree, 0, leaves[0], f)
    rows.append((f"f={f}", f"chain5={dec(chain)}", f"complete5={dec(comp)}",
                 f"tree leaf={dec(tree_any)}"))
show("3. Payload forwarding: P(reach sink)", rows)

# 4. partial deployment census n=4
rows = [(f"upgraded={k}/4", dec(census_partial(4, k))) for k in range(5)]
show("4. Partial MASIF deployment, census n=4 attack rate", rows)

# 5. min upgrades vs min vertex cut on structured graphs
rows = []
for name, adj, src, sink in [
        ("chain5", chain_graph(5), 0, 4),
        ("complete4", complete_digraph(4), 0, 3),
        ("complete5", complete_digraph(5), 0, 4),
        ("tree2x3 root->leaf", tree_graph(2, 3), 0, 7)]:
    rows.append((name, f"min_upgrades={min_upgrades(adj, src, sink)}",
                 f"min_vertex_cut={min_vertex_cut(adj, src, sink)}"))
show("5. Cheapest way to block: upgrade vs remove agents", rows)

# 6. utility frontier over task mix
rows = []
for cross in (F(0), F(1, 4), F(1, 2), F(3, 4), F(1)):
    u = utility_frontier(cross, F(1, 2))
    rows.append((f"cross-agent={cross}",
                 *(f"{p}={dec(u[p])}" for p in u)))
show("6. Legit utility vs cross-agent task fraction", rows)

# 7. schema covert channel
rows = []
for fields, values in [(1, 2), (2, 4), (3, 4), (4, 8), (2, 16), (5, 4)]:
    ctrl, naive = schema_attack_probability(fields, values, 1)
    rows.append((f"fields={fields} values={values}",
                 f"messages={schema_messages(fields, values)}",
                 f"bits={schema_bits(fields, values)}",
                 f"attacker-controlled={ctrl}", f"naive-random={naive}"))
for values, white in [(8, 8), (8, 4), (8, 2), (8, 1)]:
    legit, can_pick = whitelist_tradeoff(values, white)
    rows.append((f"whitelist {white}/{values}", f"legit pass={dec(legit)}",
                 f"attacker picks allowed value={can_pick}"))
show("7. Schema boundary: covert channel + argument whitelist", rows)

# 8. endorsement chains
rows = []
for eps in (F(1, 20), F(1, 10), F(1, 4)):
    rows.append((f"eps={eps}",
                 *(f"L={length}:{dec(endorsement_attack(length, eps))}"
                   for length in (1, 2, 4, 8))))
show("8. Endorsement: P(some trusted endorser fooled)", rows)

# 9. infection spread on complete digraph n=5
rows = []
adj = complete_digraph(5)
for rounds in range(0, 5):
    dist = infection_distribution(adj, 0, rounds, F(1, 4))
    rows.append((f"round={rounds}",
                 f"E[infected]={dec(expected_infected(dist))}",
                 f"P(sink infected)={dec(infection_probability(dist, 4))}"))
show("9. SI infection spread, complete5, f=1/4", rows)

# 10. audit + ABAC + cost break-even
rows = []
for hops in (1, 2, 4, 8):
    rows.append((f"hops before sink={hops}",
                 f"d=1/4 detect={dec(audit_detection(hops, F(1, 4)))}",
                 f"d=1/2 detect={dec(audit_detection(hops, F(1, 2)))}"))
for holders in (1, 2, 4, 8):
    rows.append((f"permission holders={holders}/8",
                 f"abac attack={dec(abac_attack_rate(8, holders))}"))
for loss, overhead in [(100, 1), (100, F(1, 10)), (10, 1), (1000, 1)]:
    rows.append((f"loss={loss} overhead={overhead}",
                 f"breakeven attack p={overhead_breakeven(F(0), loss, overhead)}"))
show("10. Audit detection / ABAC holders / cost break-even", rows)
