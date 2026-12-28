"""Tests for the brand and hostname signals added on 2026-12-28."""

import unittest

from features import (
    brand_impersonation,
    deceptive_subdomain,
    hostname_keyword_count,
    known_brand_domain,
    on_free_hosting_platform,
)
from model import classify, score_url


def verdict(url: str) -> str:
    return classify(score_url(url)[0])


class RealSignInPagesTests(unittest.TestCase):
    def test_real_sign_in_pages_are_safe(self):
        """The first three scored PHISHING before these signals existed."""
        for url in (
            "https://accounts.google.com/signin/v2/identifier",
            "https://login.microsoftonline.com/common/oauth2/authorize",
            "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go",
            "https://appleid.apple.com/account/manage",
            "https://www.paypal.com/signin",
        ):
            with self.subTest(url=url):
                self.assertEqual(verdict(url), "SAFE")


class BrandImpersonationTests(unittest.TestCase):
    def test_brand_on_someone_elses_domain(self):
        for url in (
            "https://usps-redelivery-fee.example/track",
            "https://accounts-instagram.example/",
            "https://amaz0n-security.example/signin",
            "https://amazonprimevideogratis.example/",
            "https://netflix-billing.web.app/update",
            "https://wells-fargo-alerts.example/",
            "https://steamcommunlty.com/gift",
        ):
            with self.subTest(url=url):
                self.assertEqual(brand_impersonation(url), 1)
                self.assertNotEqual(verdict(url), "SAFE")

    def test_lookalike_letters(self):
        for url in ("https://xn--pple-43d.example/", "https://xn--pypal-4ve.example/"):
            with self.subTest(url=url):
                self.assertEqual(brand_impersonation(url), 1)

    def test_legitimate_names_are_left_alone(self):
        for url in (
            "https://www.amazon.co.uk/",
            "https://s3.amazonaws.com/bucket",
            "https://console.huaweicloud.com/",
            "https://dns.google/",
            "https://www.adpdata.example/",
            "https://apple-orchard.example/",
            "https://xn--mnchen-3ya.example/",
            "https://xn--e1aybc.xn--p1ai/",
            "https://xn--99999999.example/",
            "not-a-url",
            "http://[broken",
        ):
            with self.subTest(url=url):
                self.assertEqual(brand_impersonation(url), 0)


class KnownBrandDomainTests(unittest.TestCase):
    def test_no_trust_for_pages_anyone_can_publish(self):
        for url in (
            "https://sites.google.com/view/account-verify",
            "https://docs.google.com/forms/d/x/viewform",
            "https://github.com/someone/repo",
            "https://bucket.s3.amazonaws.com/login.html",
        ):
            with self.subTest(url=url):
                self.assertEqual(known_brand_domain(url), 0)

    def test_no_trust_for_open_redirects(self):
        for url in (
            "https://www.google.com/url?q=https://evil.example/login",
            "https://www.google.com/url?q=https%3A%2F%2Fevil.example",
        ):
            with self.subTest(url=url):
                self.assertEqual(known_brand_domain(url), 0)

    def test_userinfo_and_subdomain_tricks_earn_no_trust(self):
        self.assertEqual(known_brand_domain("http://paypal.com@evil.example/"), 0)
        self.assertEqual(known_brand_domain("https://paypal.com.evil.example/"), 0)


class HostnameTests(unittest.TestCase):
    def test_fake_dot_com(self):
        for url in (
            "https://apple.com.id-verify.example/",
            "https://usps.com-revz.example/i",
        ):
            with self.subTest(url=url):
                self.assertEqual(deceptive_subdomain(url), 1)
        for url in ("https://www.example.com.br/", "https://example.com/", "https://community.example/"):
            with self.subTest(url=url):
                self.assertEqual(deceptive_subdomain(url), 0)

    def test_keywords_count_only_in_the_registered_name(self):
        self.assertEqual(hostname_keyword_count("https://login.example.com/account"), 0)
        self.assertEqual(hostname_keyword_count("https://example-login.com/"), 1)

    def test_blogspot_on_any_country_ending(self):
        self.assertEqual(on_free_hosting_platform("https://x.blogspot.co.at/"), 1)
        self.assertEqual(on_free_hosting_platform("https://blogspot.com/"), 0)


if __name__ == "__main__":
    unittest.main()
