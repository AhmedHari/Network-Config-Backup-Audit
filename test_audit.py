import json,stat,tempfile,unittest
from pathlib import Path
from audit import sanitize,snapshot,verify,compare,compliance
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        self.fi=json.loads(Path("fixtures.json").read_text());self.a=self.p/"a";self.b=self.p/"b";self.a.write_text(self.fi["baseline"]);self.b.write_text(self.fi["changed"])
    def sn(self,p,d="LAB-R1"):return snapshot(d,p,self.p/"snapshots")
    def test_redaction(self):
        out,n=sanitize("username u secret AAA\nsnmp-server community BBB RO\n key-string CCC\ncrypto isakmp key DDD\n")
        self.assertEqual(n,4)
        for s in ("AAA","BBB","CCC","DDD"):self.assertNotIn(s,out)
    def test_baseline(self):self.assertTrue(all(s=="PASS" for _,s in compliance(sanitize(self.fi["baseline"])[0])))
    def test_drift(self):
        a,b=self.sn(self.a),self.sn(self.b);d=compare(a,b)
        self.assertIn("+ transport input telnet ssh",d);self.assertIn("-logging host",d);self.assertNotIn("PLACEHOLDER",d)
        rules=dict(compliance(verify(b)[1]));self.assertEqual(rules["VTY blocks SSH only"],"FAIL");self.assertEqual(rules["Remote syslog destination"],"REVIEW")
    def test_integrity_mode(self):
        p=self.sn(self.a);self.assertEqual(verify(p)[0]["redacted_lines"],1);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700);self.assertEqual(stat.S_IMODE((p/"sanitized.cfg").stat().st_mode),0o600)
        (p/"sanitized.cfg").write_text("corrupted")
        with self.assertRaises(ValueError):verify(p)
    def test_different_device(self):
        with self.assertRaises(ValueError):compare(self.sn(self.a),self.sn(self.b,"LAB-R2"))
    def test_invalid_device(self):
        with self.assertRaises(ValueError):self.sn(self.a,"../escape")
    def test_multiple_vty(self):
        self.assertEqual(dict(compliance("line vty 0 4\n transport input ssh\n!\nline vty 5 15\n transport input telnet\n"))["VTY blocks SSH only"],"FAIL")
    def test_secret_changes_hidden(self):self.assertEqual(sanitize("username a secret x")[0],sanitize("username a secret y")[0])
if __name__=="__main__":unittest.main()
