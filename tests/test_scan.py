import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import augelith_sbom_scan as s

CDX = {"bomFormat": "CycloneDX", "components": [
    {"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},
    {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"},
    {"name": "firmware", "version": "2.0", "components": [{"name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"}]}]}
SPDX = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "requests", "versionInfo": "2.19.0", "externalRefs": [
    {"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.19.0"}]}]}


def nep(url, body=None):
    if url == s.OSV_BATCH:
        res = []
        for q in body["queries"]:
            p = q["package"]["purl"]
            res.append({"vulns": [{"id": "GHSA-jfh8-c2jp-5v3q"}]} if "log4j" in p else {"vulns": [{"id": "CVE-2018-18074"}]} if "requests" in p else {})
        return {"results": res}
    if url == s.KEV_URL:
        return {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
    if url.startswith(s.OSV_VULN):
        return {"aliases": ["CVE-2021-44228"]}
    raise AssertionError(url)


class Tests(unittest.TestCase):
    def test_cyclonedx(self):
        c = s.read_sbom(CDX)
        self.assertEqual([x.name for x in c], ["log4j-core", "lodash", "firmware", "zlib"])
        self.assertEqual(c[0].purl, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
        self.assertEqual(c[2].purl, "")
        self.assertEqual(s.check(c, nep), [])
        self.assertEqual(c[0].exploited, ["CVE-2021-44228"])
        md = s.markdown(c, [], "sbom.json")
        self.assertIn("Actively exploited", md)
        self.assertIn("augelith.com", md)

    def test_spdx_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sbom.json")
            json.dump(SPDX, open(p, "w"))
            orig = s._http
            s._http = nep
            try:
                s.check.__defaults__ = (nep,)
                self.assertEqual(s.main([p]), 0)               # known, not exploited
                self.assertEqual(s.main([p, "--fail-on", "any"]), 1)
                json.dump(CDX, open(p, "w"))
                self.assertEqual(s.main([p]), 1)               # exploited
                self.assertEqual(s.main([p, "--fail-on", "none"]), 0)
            finally:
                s._http = orig
                s.check.__defaults__ = (orig,)
            open(p, "w").write("{}")
            self.assertEqual(s.main([p]), 2)

    def test_unreachable_source(self):
        def kapot(url, body=None):
            raise OSError("offline")
        c = s.read_sbom(CDX)
        w = s.check(c, kapot)
        self.assertEqual(len(w), 2)


if __name__ == "__main__":
    unittest.main()
