"""Contract checks for measurement parsing and scoring; no VM required."""
import unittest
import json
import tempfile
from pathlib import Path
from analyze import normalized_path, percentiles, quality, score, score_log, log_quality, vector_mapping, latency_tail
from run import selected, verify_cpu_command, verify_cpu_flags, search_request
from cpu_spike import patch_launch
from profile_analysis import http_phases, clock_bounds


class HarnessTests(unittest.TestCase):
    def test_clock_probe_bounds_preserve_uncertainty_and_reject_inconsistent_clocks(self):
        samples = [{'host_before_ns': 1000, 'guest_ns': 900, 'host_after_ns': 1100},
                   {'host_before_ns': 1200, 'guest_ns': 1150, 'host_after_ns': 1300}]
        self.assertEqual(clock_bounds(samples), (100, 150))
        samples.append({'host_before_ns': 2200, 'guest_ns': 1500, 'host_after_ns': 2300})
        with self.assertRaises(ValueError):
            clock_bounds(samples)

    def test_http_profile_distinguishes_body_delivery_from_eof_wait(self):
        row = dict(zip(['connect_ms', 'sent_ms', 'first_byte_ms', 'body_complete_ms', 'eof_ms'],
                       ['1', '2', '22', '25', '225']))
        self.assertEqual(http_phases(row), {'connect_ms': 1, 'send_ms': 1, 'wait_first_byte_ms': 20,
                                          'read_body_ms': 3, 'wait_eof_ms': 200})
        row['eof_ms'] = '24'
        with self.assertRaises(ValueError):
            http_phases(row)
    def test_latency_tail_preserves_engine_and_end_to_end_measurements_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            guest = Path(directory)
            (guest / "query-2-q1.json").write_text(json.dumps({"took": 124}))
            (guest / "query-3-q2.json").write_text(json.dumps({"took": 20}))
            tail = latency_tail(guest, [{"round": "3", "id": "q2", "elapsed_ms": "19.5"},
                                        {"round": "2", "id": "q1", "elapsed_ms": "423.668"}])
            self.assertEqual(tail[0]["id"], "q1")
            self.assertAlmostEqual(tail[0]["elapsed_minus_took_ms"], 299.668)
            self.assertEqual(tail[1]["elapsed_minus_took_ms"], -0.5)
        self.assertEqual(percentiles(list(range(1, 101)))["p99"], 99)

    def test_latency_candidates_keep_the_strict_log_branch(self):
        control = search_request("stdout absentlogtoken293a", "message-filter")
        topk = search_request("stdout absentlogtoken293a", "message-filter-topk")
        self.assertFalse(topk.pop("track_total_hits"))
        self.assertEqual(topk, control)
        mapped = search_request("stdout absentlogtoken293a", "message-mapped-topk")
        self.assertEqual(mapped["post_filter"], control["post_filter"])
        self.assertEqual(mapped["query"]["multi_match"]["fields"],
                         [f for f in control["query"]["multi_match"]["fields"] if f != "text"])
        for profile in ["message-index-topk", "message-mapped-topk"]:
            candidate = search_request("stdout absentlogtoken293a", profile)
            self.assertEqual(candidate["post_filter"]["bool"]["should"][1], control["post_filter"]["bool"]["should"][1])
            self.assertEqual(candidate["size"], 5)

    def test_log_post_filter_does_not_replace_the_scoring_query(self):
        request = search_request("stdout absentlogtoken293a", "message-filter")
        gate = request.pop("post_filter")["bool"]
        self.assertEqual(request, search_request("stdout absentlogtoken293a", "message-boost"))
        self.assertEqual(gate["minimum_should_match"], 1)
        self.assertEqual(gate["should"], [
            {"bool": {"must_not": [{"exists": {"field": "message"}}]}},
            {"match": {"message": {"query": "stdout absentlogtoken293a", "operator": "and"}}}])

    def test_strict_log_gate_catches_partial_matches_and_missing_positive_records(self):
        positive = {"message_prefix": "stdout budget", "correct_record_rank": 1, "log_hits": 1}
        negative = {"message_prefix": None, "correct_record_rank": None, "log_hits": 0}
        self.assertTrue(log_quality([positive, negative])["passed"])
        self.assertFalse(log_quality([positive, {**negative, "log_hits": 1}])["passed"])
        self.assertFalse(log_quality([{**positive, "correct_record_rank": None}, negative])["passed"])
        self.assertFalse(log_quality([])["passed"])

    def test_strict_log_fusion_keeps_code_query_and_has_no_or_log_fallback(self):
        baseline = search_request("stdout absentlogtoken293a", "baseline")
        request = search_request("stdout absentlogtoken293a", "message-rrf")
        legs = request["query"]["hybrid"]["queries"]
        baseline["query"]["multi_match"]["fields"].remove("message")
        self.assertEqual(legs[0]["query"], baseline["query"])
        self.assertEqual(legs[1]["query"], {"match": {"message": {
            "query": "stdout absentlogtoken293a", "operator": "and"}}})
        self.assertEqual(len(legs), 2)
        self.assertEqual(request["size"], 5)

    def test_message_boost_preserves_the_baseline_query_except_one_field_weight(self):
        baseline = search_request("arbitrary user text", "baseline")
        candidate = search_request("arbitrary user text", "message-boost")
        self.assertEqual(candidate["query"]["multi_match"]["fields"][-1], "message^8")
        candidate["query"]["multi_match"]["fields"][-1] = "message"
        self.assertEqual(candidate, baseline)

    def test_log_scoring_requires_the_correct_record_not_just_the_file(self):
        case = {"id": "log", "query": "stdout budget exceeded", "message_prefix": "stdout budget exceeded"}
        response = {"hits": {"hits": [
            {"_source": {"path": "diagnostics.jsonl", "message": "overlay cleanup access denied"}},
            {"_source": {"path": "diagnostics.jsonl", "message": "stdout budget exceeded; execution process group terminated"}}]}}
        self.assertEqual(score_log(case, response)["correct_record_rank"], 2)
        response["hits"]["hits"].pop()
        self.assertIsNone(score_log(case, response)["correct_record_rank"])
        negative = score_log({**case, "message_prefix": None}, response)
        self.assertIsNone(negative["correct_record_rank"])
        self.assertEqual(negative["log_hits"], 1)
        with self.assertRaises(ValueError):
            score_log(case, {"timed_out": True})

    def test_failed_compound_profile_is_reproducible_without_relevance_labels(self):
        body = search_request("expired TCG handshake", "message-and")
        branches = body["query"]["dis_max"]["queries"]
        self.assertNotIn("message", branches[0]["multi_match"]["fields"])
        self.assertEqual(branches[1]["match"]["message"], {"query": "expired TCG handshake", "operator": "and", "boost": 8})
        self.assertEqual(search_request("x", "baseline")["query"]["multi_match"]["fields"][-1], "message")
        with self.assertRaises(ValueError):
            search_request("x", "unknown")

    def test_rank_scoring_does_not_turn_errors_into_misses(self):
        query = {"id": "q", "query": "x", "category": "symbol", "relevant": ["a.rs"]}
        result = score(query, {"hits": {"hits": [
            {"_source": {"ax_path": "/workspace/spike/corpus/wrong.rs"}},
            {"_source": {"ax_path": "/workspace/spike/corpus/a.rs"}}]}})
        self.assertEqual(result["rank_at_5"], 2)
        self.assertEqual(quality([result])["all_positive"]["mrr_at_5"], 0.5)
        for broken in [{"error": "rejected"}, {"timed_out": True}, {"_shards": {"failed": 1}}]:
            with self.assertRaises(ValueError):
                score(query, broken)

    def test_negative_and_percentiles_are_explicit(self):
        item = score({"id": "none", "query": "absent", "category": "negative", "relevant": []}, {"hits": {"hits": []}})
        self.assertTrue(item["empty"])
        self.assertEqual(quality([item])["negative"]["empty_results"], 1)
        self.assertEqual(percentiles(list(range(1, 21)))["p95"], 19)
        with self.assertRaises(ValueError):
            percentiles([])

    def test_corpus_scope_excludes_keys_builds_and_local_settings(self):
        self.assertTrue(selected("crates/sandbox-core/src/exec.rs"))
        self.assertTrue(selected("BRD.md"))
        for path in [".env", ".cache/keys/dev-bundle.key", "target/generated.rs", ".agents/skills/a/SKILL.md"]:
            self.assertFalse(selected(path))
        self.assertEqual(normalized_path({"ax_path": "corpus/BRD.md"}), "BRD.md")
        self.assertIsNone(normalized_path({}))

    def test_nested_mapping_cannot_silently_enable_embeddings(self):
        self.assertFalse(vector_mapping({"properties": {"body": {"type": "text"}}}))
        self.assertTrue(vector_mapping({"index": {"mappings": {"properties": {"body": {"type": "semantic_text"}}}}}))

    def test_cpu_evidence_cannot_confuse_model_name_with_available_flags(self):
        verify_cpu_command('qemu.exe -cpu "qemu64,+ssse3" -accel tcg,tb-size=32', "ssse3")
        verify_cpu_flags("flags : sse sse2 pni ssse3\n", "ssse3")
        verify_cpu_flags("flags : ssse3 sse4_1 sse4_2 popcnt\n", "nehalem")
        for command in ['qemu.exe', 'qemu.exe -cpu Nehalem-v1', 'qemu.exe -cpu qemu64,+ssse3 -cpu max']:
            with self.assertRaises(RuntimeError):
                verify_cpu_command(command, "ssse3")
        for info in ['model name : SSSE3 CPU\nflags : sse sse2\n', 'flags : ssse3 sse4_1\n', 'flags : ssse3\nflags : sse2\n']:
            with self.assertRaises(RuntimeError):
                verify_cpu_flags(info, "ssse3")

    def test_cpu_patch_is_exact_and_refuses_source_drift(self):
        source = ('            GuestArch::X86_64 => {\n'
                  '                args.push("q35".into());\n'
                  '            }\n'
                  '        assert!(!args.contains(&"-cpu".to_owned()));\n')
        patched = patch_launch(source, "ssse3")
        self.assertIn('if self.accelerator == Accelerator::Tcg', patched)
        self.assertIn('args.push("qemu64,+ssse3".into());', patched)
        self.assertNotIn('"max"', patched)
        for drifted in [source + source, source.replace('q35', 'other'), patched]:
            with self.assertRaises(ValueError):
                patch_launch(drifted, "ssse3")


if __name__ == "__main__":
    unittest.main()
