import unittest
from fractions import Fraction as F

from masif.core import (
    abac_attack_rate, attack_all_untrusted, attack_local_ifc, attack_masif,
    attack_partial, audit_detection, census_graphs, census_partial,
    census_utility, chain_graph, chain_label_loss, complete_digraph,
    digraphs, endorsement_attack, expected_boundaries_to_loss,
    expected_infected, forward_reach_probability, infection_distribution,
    infection_probability, legit_pass, min_upgrades, min_vertex_cut,
    overhead_breakeven, path_exists, reachable, schema_attack_probability,
    schema_bits, schema_messages, tree_graph, utility_frontier,
    whitelist_tradeoff,
)


class TestGraphCensus(unittest.TestCase):
    def test_local_ifc_census_exact(self):
        rates, total = census_graphs(3)
        self.assertEqual(total, 384)
        self.assertEqual(rates["local_ifc"], F(5, 8))
        rates4, _ = census_graphs(4)
        self.assertEqual(rates4["local_ifc"], F(3, 4))

    def test_global_policies_never_leak(self):
        for n in (3, 4):
            rates, _ = census_graphs(n)
            self.assertEqual(rates["all_untrusted"], 0)
            self.assertEqual(rates["masif"], 0)

    def test_same_node_cycle_launders_label(self):
        rates, _ = census_graphs(3, same_node=True)
        self.assertEqual(rates["local_ifc"], F(1, 2))
        rates4, _ = census_graphs(4, same_node=True)
        self.assertEqual(rates4["local_ifc"], F(181, 256))

    def test_single_agent_blocked_without_cycle(self):
        adj = chain_graph(3)
        self.assertFalse(attack_local_ifc(adj, 0, 0))
        self.assertTrue(attack_local_ifc(adj, 0, 2))
        cyc = (frozenset([1]), frozenset([0]))
        self.assertTrue(attack_local_ifc(cyc, 0, 0))

    def test_utility_census(self):
        self.assertEqual(census_utility(4)["all_untrusted"], F(1, 4))
        self.assertEqual(census_utility(4)["masif"], 1)
        self.assertEqual(census_utility(4)["local_ifc"], 1)

    def test_legit_pass_rules(self):
        self.assertFalse(legit_pass("all_untrusted", 0, 1, True))
        self.assertTrue(legit_pass("all_untrusted", 1, 1, False))
        self.assertTrue(legit_pass("masif", 0, 1, False))
        with self.assertRaises(ValueError):
            legit_pass("nope", 0, 1, True)


class TestChainsAndForwarding(unittest.TestCase):
    def test_label_loss(self):
        self.assertEqual(chain_label_loss(1, F(1)), 1)
        self.assertEqual(chain_label_loss(4, F(1, 2)), F(15, 16))
        self.assertEqual(chain_label_loss(8, F(1, 10)), 1 - F(9, 10) ** 8)
        self.assertEqual(expected_boundaries_to_loss(F(1, 4)), 4)

    def test_forwarding_topology_dominates(self):
        f = F(1, 2)
        self.assertEqual(
            forward_reach_probability(chain_graph(5), 0, 4, f), F(1, 16))
        self.assertEqual(
            forward_reach_probability(complete_digraph(5), 0, 4, f),
            F(437, 512))
        self.assertEqual(
            forward_reach_probability(complete_digraph(4), 0, 3, f), F(3, 4))

    def test_forwarding_extremes(self):
        adj = complete_digraph(4)
        self.assertEqual(forward_reach_probability(adj, 0, 3, F(0)), 0)
        self.assertEqual(forward_reach_probability(adj, 0, 3, F(1)), 1)


class TestPartialDeployment(unittest.TestCase):
    def test_census_partial_exact(self):
        self.assertEqual(census_partial(4, 0), F(3, 4))
        self.assertEqual(census_partial(4, 3), F(2593, 4096))
        self.assertEqual(census_partial(4, 4), 0)

    def test_partial_monotone_but_weakest_link(self):
        rates = [census_partial(4, k) for k in range(5)]
        self.assertTrue(all(a >= b for a, b in zip(rates, rates[1:])))
        # upgrading 3 of 4 agents removes barely a sixth of the risk
        self.assertGreater(rates[3], rates[0] * F(5, 6))

    def test_source_must_upgrade_if_payload_can_return(self):
        adj = complete_digraph(4)
        self.assertTrue(attack_partial(adj, 0, 3, frozenset({1, 2, 3})))
        self.assertFalse(attack_partial(adj, 0, 3, frozenset({0, 1, 2, 3})))
        # on a chain the source never receives its own payload back
        self.assertFalse(
            attack_partial(chain_graph(5), 0, 4, frozenset({1, 2, 3, 4})))

    def test_min_upgrades_vs_vertex_cut(self):
        self.assertEqual(min_upgrades(chain_graph(5), 0, 4), 4)
        self.assertEqual(min_vertex_cut(chain_graph(5), 0, 4), 1)
        self.assertEqual(min_upgrades(complete_digraph(4), 0, 3), 4)
        self.assertIsNone(min_vertex_cut(complete_digraph(4), 0, 3))
        self.assertEqual(min_upgrades(tree_graph(2, 3), 0, 7), 3)
        self.assertEqual(min_vertex_cut(tree_graph(2, 3), 0, 7), 1)


class TestSchemaChannel(unittest.TestCase):
    def test_messages_and_bits(self):
        self.assertEqual(schema_messages(4, 8), 4096)
        self.assertEqual(schema_bits(4, 8), 12)
        self.assertIsNone(schema_bits(2, 3))

    def test_attacker_controls_fields_not_random(self):
        controlled, naive = schema_attack_probability(4, 8, 1)
        self.assertEqual(controlled, 1)
        self.assertEqual(naive, F(1, 4096))
        self.assertEqual(schema_attack_probability(4, 8, 0), (F(0), F(0)))

    def test_whitelist_tradeoff(self):
        legit, can_pick = whitelist_tradeoff(8, 2)
        self.assertEqual(legit, F(1, 4))
        self.assertTrue(can_pick)


class TestEndorsementInfectionAudit(unittest.TestCase):
    def test_endorsement_chain(self):
        self.assertEqual(endorsement_attack(1, F(1, 10)), F(1, 10))
        self.assertEqual(endorsement_attack(8, F(1, 10)), 1 - F(9, 10) ** 8)
        self.assertGreater(endorsement_attack(8, F(1, 20)), F(1, 3))

    def test_infection_exact(self):
        adj = complete_digraph(5)
        dist1 = infection_distribution(adj, 0, 1, F(1, 4))
        self.assertEqual(expected_infected(dist1), 2)
        self.assertEqual(infection_probability(dist1, 4), F(1, 4))
        dist4 = infection_distribution(adj, 0, 4, F(1, 4))
        self.assertEqual(expected_infected(dist4), F(239, 64))
        self.assertEqual(infection_probability(dist4, 4), F(175, 256))
        self.assertEqual(sum(dist4.values()), 1)

    def test_audit_detection(self):
        self.assertEqual(audit_detection(1, F(1, 4)), F(1, 4))
        self.assertEqual(audit_detection(4, F(1, 2)), F(15, 16))
        self.assertEqual(audit_detection(0, F(1, 2)), 0)

    def test_abac_and_breakeven(self):
        self.assertEqual(abac_attack_rate(8, 1), F(1, 8))
        self.assertEqual(abac_attack_rate(8, 8), 1)
        self.assertEqual(overhead_breakeven(F(0), 100, F(1, 10)), F(1, 1000))

    def test_utility_frontier(self):
        u = utility_frontier(F(3, 4), F(1, 2))
        self.assertEqual(u["all_untrusted"], F(1, 4))
        self.assertEqual(u["masif"], 1)
        self.assertEqual(u["local_ifc"], 1)

    def test_reachable_and_path(self):
        adj = chain_graph(4)
        self.assertEqual(reachable(adj, 0), {0, 1, 2, 3})
        self.assertTrue(path_exists(adj, 0, 3, min_edges=3))
        self.assertFalse(path_exists(adj, 0, 3, min_edges=4))
        self.assertEqual(len(list(digraphs(3))), 64)


if __name__ == "__main__":
    unittest.main()
