import json
import pathlib
import unittest

from sms_otp_audit import audit

EX = pathlib.Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return json.loads((EX / name).read_text(encoding="utf-8-sig"))


def statuses(doc):
    return {f["id"]: f["status"] for f in audit(doc)["findings"]}


class AuditTests(unittest.TestCase):
    def test_good_passes_everything(self):
        r = audit(load("good.json"))
        self.assertEqual(r["overall"], "PASS")
        self.assertEqual(len(r["findings"]), 12)

    def test_bad_fails_everything(self):
        r = statuses(load("bad.json"))
        self.assertEqual(len(r), 12)
        self.assertTrue(all(s == "FAIL" for s in r.values()), r)

    def test_boundaries(self):
        d = load("good.json")
        d["otp"]["digits"], d["otp"]["ttl_seconds"] = 6, 600
        d["rate_limits"]["verify_attempts"] = 100
        d["sms"]["max_sends_per_window"], d["sms"]["resend_cooldown_seconds"] = 20, 30
        s = statuses(d)
        self.assertEqual((s["GEN-02"], s["GEN-04"], s["LIM-01"], s["SMS-04"]), ("PASS",) * 4)
        d["otp"]["digits"], d["otp"]["ttl_seconds"] = 5, 601
        d["rate_limits"]["verify_attempts"] = 101
        d["sms"]["max_sends_per_window"], d["sms"]["resend_cooldown_seconds"] = 0, 0
        s = statuses(d)
        self.assertEqual((s["GEN-02"], s["GEN-04"], s["LIM-01"], s["SMS-04"]), ("FAIL",) * 4)

    def test_missing_evidence_is_inconclusive_not_pass(self):
        d = load("good.json")
        d["predictor"]["attacks"] = []
        del d["stats"]
        del d["sms"]
        s = statuses(d)
        for cid in ("GEN-01", "GEN-05", "GEN-06", "LIM-01", "LIM-03",
                    "SMS-01", "SMS-02", "SMS-03", "SMS-04"):
            self.assertEqual(s[cid], "INCONCLUSIVE", cid)

    def test_attack_without_boolean_success_is_inconclusive(self):
        d = load("good.json")
        d["predictor"]["attacks"] = [{"type": "markov_topk", "accuracy": 50.0}]
        self.assertEqual(statuses(d)["GEN-01"], "INCONCLUSIVE")

    def test_salted_hash_without_pepper_warns(self):
        d = load("good.json")
        d["otp"]["storage"] = "hash_salted"
        self.assertEqual(statuses(d)["GEN-08"], "WARN")

    def test_temporary_lock_on_max_attempts_warns(self):
        d = load("good.json")
        d["rate_limits"]["on_max_attempts"] = "temporary_lock"
        self.assertEqual(statuses(d)["LIM-01"], "WARN")

    def test_new_code_resetting_counter_fails(self):
        d = load("good.json")
        d["rate_limits"]["reset_on_new_code"] = True
        self.assertEqual(statuses(d)["LIM-03"], "FAIL")

    def test_weak_generator_fails_even_if_csprng_claimed(self):
        d = load("good.json")
        d["otp"]["generator"] = "java.util.Random"
        self.assertEqual(statuses(d)["GEN-01"], "FAIL")

    def test_sms_email_channel_rejected_by_800_63b(self):
        d = load("good.json")
        d["sms"]["channel"] = "email"
        self.assertEqual(statuses(d)["SMS-01"], "FAIL")

    def test_sms_restricted_authenticator_requirements(self):
        d = load("good.json")
        d["sms"]["unrestricted_alternative"] = False
        self.assertEqual(statuses(d)["SMS-02"], "FAIL")

    def test_sms_sim_swap_should_warns_and_phone_rebind_shall_fails(self):
        d = load("good.json")
        d["sms"]["sim_swap_check"] = False
        self.assertEqual(statuses(d)["SMS-03"], "WARN")
        d["sms"]["phone_change_requires_rebinding"] = False
        self.assertEqual(statuses(d)["SMS-03"], "FAIL")

    def test_sms_resend_controls_and_flooding(self):
        d = load("good.json")
        d["sms"]["resend_cooldown_seconds"] = 10
        self.assertEqual(statuses(d)["SMS-04"], "WARN")
        d["predictor"]["attacks"].append({"type": "sms_flooding", "success": True})
        self.assertEqual(statuses(d)["SMS-04"], "FAIL")


if __name__ == "__main__":
    unittest.main()
