#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("qualification", Path(__file__).with_name("wonhee-qualification.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

class QualificationTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(q.parse_version("  versionCode=214 minSdk=26"), 214)
        self.assertIsNone(q.parse_version("not installed"))
    def test_pss(self):
        self.assertEqual(q.parse_pss(" TOTAL PSS: 12345"), 12345)
        self.assertEqual(q.parse_pss("  TOTAL 456 123 234"), 456)
        self.assertIsNone(q.parse_pss("unknown"))
    def test_ticks(self):
        fields = ["0"] * 20
        fields[0] = "S"
        fields[11], fields[12], fields[19] = "30", "20", "800"
        self.assertEqual(q.parse_ticks("7 (a b)c) " + " ".join(fields), "7"), (50,800))
        self.assertIsNone(q.parse_ticks("8 (app) " + " ".join(fields), "7"))
        self.assertIsNone(q.parse_ticks("7 (app) S", "7"))
    def test_stats(self):
        self.assertIsNone(q.summary([]))
        self.assertEqual(q.summary([9,1,3]), {"n":3,"min":1,"median":3,"p95":9,"max":9})
    def test_wrong_version(self):
        with patch.object(q,"adb",side_effect=["SM-A366U1","versionCode=213"]):
            r=q.capture("private-serial","standard",214,2,1)
        self.assertEqual(r["tests"]["version"],"FAIL")
        self.assertNotIn("private-serial",str(r))
    def test_missing_metrics(self):
        with patch.object(q,"adb",side_effect=["Pixel 8a","versionCode=214"]), patch.object(q,"optional",return_value=""), patch.object(q.time,"sleep"):
            r=q.capture("secret","standard",214,2,1)
        self.assertEqual(r["tests"]["cpu_capture"],"UNAVAILABLE")
        self.assertEqual(r["tests"]["memory_capture"],"UNAVAILABLE")
        self.assertTrue(all(v=="NOT_TESTED" for v in r["manual_evidence"].values()))
        self.assertNotIn("secret",str(r))
if __name__ == "__main__":
    unittest.main()
