import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from release_controller import (DIST, SIGNER, load_request, increasing, request_matches,
                                validate_badging, validate_signer, manifest, package_files, release_assets_match)

R = {"mode":"publish","commit":"a"*40,"run_id":42,"artifact_id":88,"artifact_sha256":"b"*64,
     "version":"1.1.5","versionCode":7,"changes":"Synthetic release notes"}

class ReleaseSafetyTests(unittest.TestCase):
    def test_request_modes_and_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"request.json"
            for data in ({"mode":"disabled"}, R, dict(R,mode="test")):
                p.write_text(json.dumps(data))
                self.assertEqual(load_request(p),data)
            for data in (dict(R,commit="main"),dict(R,mode="other"),dict(R,versionCode=True),dict(R,extra="x")):
                p.write_text(json.dumps(data))
                with self.assertRaises(ValueError): load_request(p)
    def test_monotonic_and_candidate_binding(self):
        increasing(R, {"version":"1.1.4","versionCode":6})
        for prev in ({"version":"1.1.5","versionCode":6},{"version":"1.1.4","versionCode":7}):
            with self.assertRaises(ValueError): increasing(R,prev)
        c = dict(R,state="UNSIGNED_NOT_APPROVED_FOR_PUBLICATION")
        request_matches(R,c)
        with self.assertRaises(ValueError): request_matches(R,dict(c,artifact_id=99))
    def test_package_identity(self):
        b = ("package: name='net.erlix.scanner' versionCode='7' versionName='1.1.5'\n"
             "sdkVersion:'28'")
        validate_badging(b,R)
        for x in (b.replace("net.erlix.scanner","other"),b.replace("versionCode='7'","versionCode='6'"),
                  b.replace("sdkVersion:'28'", "sdkVersion:'27'"), b+"\napplication-debuggable"):
            with self.assertRaises(ValueError): validate_badging(x,R)
    def test_signing_identity(self):
        def cert(s): return ("Verified using v2 scheme (APK Signature Scheme v2): false\n"
          "Verified using v3 scheme (APK Signature Scheme v3): true\nSigner #1 certificate SHA-256 digest: "+s+"\n")
        validate_signer(cert(SIGNER))
        validate_signer(cert("f"*64),test=True)
        for x,test in ((cert("f"*64),False),(cert(SIGNER),True),(cert(SIGNER).replace("v3 scheme (APK Signature Scheme v3): true","v3 scheme (APK Signature Scheme v3): false"),False)):
            with self.assertRaises(ValueError): validate_signer(x,test)
    def test_packaging_and_verify_uploaded_digests(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"signed.apk";p.write_bytes(b"synthetic test data")
            folder=Path(d)/"release"
            with self.assertRaises(ValueError): manifest(dict(R,mode="test"),p,folder)
            manifest(R,p,folder)
            files=package_files(R,folder)
            release={"tag_name":"v1.1.5","prerelease":False,"assets":[
                {"name":f.name,"size":f.stat().st_size,"digest":"sha256:"+hashlib.sha256(f.read_bytes()).hexdigest()} for f in files]}
            release_assets_match(release,files,"v1.1.5")
            release["assets"][0]["digest"]="sha256:"+"0"*64
            with self.assertRaises(ValueError): release_assets_match(release,files,"v1.1.5")
            files[0].write_bytes(b"tamper")
            with self.assertRaises(ValueError): package_files(R,folder)
if __name__=="__main__": unittest.main()
