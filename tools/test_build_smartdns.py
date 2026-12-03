import unittest

from build_smartdns import convert


class ConversionTests(unittest.TestCase):
    def convert_sample(self, sample):
        filler = "\n".join(f"DOMAIN-SUFFIX,filler{i}.invalid" for i in range(100))
        result, counts = convert(sample + "\n" + filler)
        return set(result.splitlines()), counts

    def test_suffix_and_exact_have_distinct_semantics(self):
        rules, _ = self.convert_sample("DOMAIN-SUFFIX,example.com\nDOMAIN,only.example.net")
        self.assertIn("example.com", rules)
        self.assertIn("-.only.example.net", rules)
        self.assertNotIn("only.example.net", rules)

    def test_all_tlds_are_retained_and_non_domain_rules_are_excluded(self):
        rules, counts = self.convert_sample(
            "DOMAIN-SUFFIX,cn\nDOMAIN-SUFFIX,xn--fiqs8s\n"
            "DOMAIN-SUFFIX,xn--55qx5d\nDOMAIN-SUFFIX,xn--io0a7i\n"
            "DOMAIN-KEYWORD,example\nIP-CIDR,192.0.2.0/24,no-resolve\n"
            "IP-CIDR6,2001:db8::/32,no-resolve"
        )
        for domain in ["cn", "xn--fiqs8s", "xn--55qx5d", "xn--io0a7i"]:
            self.assertIn(domain, rules)
        self.assertEqual(counts["suffix"], 104)
        self.assertEqual(counts["DOMAIN-KEYWORD"], 1)

    def test_normalization_and_deduplication(self):
        rules, counts = self.convert_sample(
            "\ufeff# comment\nDOMAIN-SUFFIX,EXAMPLE.COM.\n"
            "DOMAIN-SUFFIX,example.com\nDOMAIN,例子.中国"
        )
        self.assertIn("example.com", rules)
        self.assertIn("-.xn--fsqu00a.xn--fiqs8s", rules)
        self.assertEqual(counts["suffix"], 101)

    def test_invalid_input_cannot_publish(self):
        for sample in ["<html>error</html>", "DOMAIN-SUFFIX,*.example.com", "DOMAIN,", "NEW-TYPE,example.com"]:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                self.convert_sample(sample)

    def test_incomplete_download_cannot_publish(self):
        with self.assertRaises(ValueError):
            convert("DOMAIN-SUFFIX,example.com")

    def test_output_is_stable(self):
        filler = "\n".join(f"DOMAIN-SUFFIX,filler{i}.invalid" for i in range(100))
        a, _ = convert("DOMAIN,a.example.com\nDOMAIN-SUFFIX,b.example.com\n" + filler)
        b, _ = convert("DOMAIN-SUFFIX,b.example.com\nDOMAIN,a.example.com\n" + filler)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
