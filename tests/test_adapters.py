import json
import pathlib
import unittest

from sms_otp_audit import adapters, audit

MOD = pathlib.Path(__file__).resolve().parent.parent / "examples" / "modules"


class AdapterTests(unittest.TestCase):
    def test_manifest_real(self):
        doc = adapters.from_generator_manifest(json.loads((MOD / "generator_manifest.json").read_text(encoding="utf-8-sig")))
        self.assertEqual(doc["otp"]["digits"], 4)
        self.assertIs(doc["otp"]["csprng"], False)
        self.assertIn("MT19937", doc["otp"]["generator"])

    def test_manifest_optional_channel(self):
        doc = adapters.from_generator_manifest({"algorithm": "secrets", "token_length": 6, "delivery_channel": "sms"})
        self.assertIs(doc["otp"]["csprng"], True)
        self.assertEqual(doc["sms"]["channel"], "sms")

    def test_unknown_generator_does_not_guess_csprng(self):
        doc = adapters.from_generator_manifest({"algorithm": "mi_generador", "generator_details": {"digits": 6}})
        self.assertNotIn("csprng", doc["otp"])
        self.assertNotIn("sms", doc)

    def test_console_parser_real_output(self):
        r = adapters.parse_breaker_console((MOD / "breaker_console.txt").read_text(encoding="utf-8-sig"))
        atk = r["predictor"]["attacks"]
        self.assertEqual(len(atk), 2)
        self.assertEqual((atk[0]["samples_evaluated"], atk[0]["top_k"], atk[0]["search_space"]), (199, 256, 1_000_000))
        self.assertIs(atk[0]["success"], False)

    def test_breaker_json_file_and_accuracy_fallback(self):
        r = adapters.from_breaker_json(json.loads((MOD / "breaker_report.json").read_text(encoding="utf-8-sig")))
        self.assertIs(r["predictor"]["attacks"][0]["success"], False)
        r2 = adapters.from_breaker_json([{"type": "markov_topk", "samples_evaluated": 10000,
                                          "accuracy_top_k": 7.27, "top_k": 256, "search_space": 1_000_000}])
        self.assertIs(r2["predictor"]["attacks"][0]["success"], True)

    def test_binomial_detects_advantage_over_chance(self):
        a = adapters.normalize_attacks([{"type": "markov_topk", "samples_evaluated": 10000,
                                         "hits_top_k": 727, "top_k": 256, "search_space": 1_000_000}])[0]
        self.assertIs(a["success"], True)
        self.assertEqual(adapters.binom_sf(0, 100, 0.5), 1.0)

    def test_nist_alerts(self):
        d = adapters.from_nist_alerts_csv(MOD / "nist_alerts_korea.csv")
        self.assertIs(d["stats"]["nist_800_22"]["passed"], False)
        self.assertEqual(d["stats"]["nist_800_22"]["failed_tests"], ["FAIL_BLOCK_FREQ", "FAIL_FFT"])

    def test_merge_reports_conflicts_and_concatenates_attacks(self):
        m, c = adapters.merge({"otp": {"digits": 6}, "predictor": {"attacks": [1]}},
                              {"otp": {"digits": 4}, "predictor": {"attacks": [2]}, "_comment": "x"})
        self.assertEqual(m["otp"]["digits"], 4)
        self.assertEqual(m["predictor"]["attacks"], [1, 2])
        self.assertEqual(c[0][0], "otp.digits")
        self.assertNotIn("_comment", m)

    def test_full_sms_pipeline_with_all_four_module_inputs(self):
        doc, _ = adapters.merge(json.loads((MOD / "target_config.json").read_text(encoding="utf-8-sig")),
                                adapters.from_nist_alerts_csv(MOD / "nist_alerts_korea.csv"))
        doc, _ = adapters.merge(doc, adapters.from_generator_manifest(
            json.loads((MOD / "generator_manifest.json").read_text(encoding="utf-8-sig"))))
        doc, _ = adapters.merge(doc, adapters.from_breaker_json(
            json.loads((MOD / "breaker_report.json").read_text(encoding="utf-8-sig"))))
        s = {f["id"]: f["status"] for f in audit(doc)["findings"]}
        self.assertEqual((s["GEN-01"], s["GEN-02"]), ("FAIL", "FAIL"))
        for cid in ("GEN-04", "GEN-05", "GEN-06", "GEN-08", "LIM-01", "LIM-03",
                    "SMS-01", "SMS-02", "SMS-03", "SMS-04"):
            self.assertEqual(s[cid], "PASS", cid)


if __name__ == "__main__":
    unittest.main()
