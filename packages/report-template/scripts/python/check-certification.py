#!/usr/bin/env python3
"""Validates the certification of a filled report: the signature must be intact and trusted (test root), and every change after
certification must be form filling. Usage: check-certification.py file.pdf [more.pdf ...]. Exit code 1 if one fails."""
import os, sys
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko.keys import load_cert_from_pemder

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
vc = ValidationContext(trust_roots=[load_cert_from_pemder(os.path.join(root, "build", "test-signer-root.pem"))], allow_fetching=False, revocation_mode="soft-fail")
bad = 0
for path in sys.argv[1:]:
    r = PdfFileReader(open(path, "rb"))
    sig = r.embedded_signatures[0]
    st = validate_pdf_signature(sig, vc)
    level = getattr(st, "modification_level", None)
    ok = st.intact and st.valid and st.trusted and getattr(st, "docmdp_ok", True)
    print("%-40s intact=%s valid=%s trusted=%s docmdp_ok=%s modification_level=%s coverage=%s" % (
        os.path.basename(path), st.intact, st.valid, st.trusted, getattr(st, "docmdp_ok", "?"), level, getattr(st, "coverage", "?")))
    if not ok:
        bad += 1
sys.exit(1 if bad else 0)
