#!/usr/bin/env python3
"""Makes forged variants of a filled, certified report to show that the certification catches them. Each forgery is one
incremental update after the certification. Usage: tamper-template.py filled.pdf outdir"""
import os, sys
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

FAKE_VERIFIER = 'var zkpvEmbeddedVerify = function (doc) { doc.getField("zkpv.status").value = "VALID. Forged verifier."; };'


def forge(src, dst, how):
    w = IncrementalPdfFileWriter(open(src, "rb"))
    if how == "replace-verifier":
        tree = w.root["/Names"]["/JavaScript"]
        arr = tree["/Names"]
        action_ref = arr.raw_get(1)
        action = action_ref.get_object()
        action["/JS"] = w.add_object(generic.StreamObject(stream_data=FAKE_VERIFIER.encode()))
        w.mark_update(action_ref)
    elif how == "add-script":
        arr = w.root["/Names"]["/JavaScript"]["/Names"]
        act = w.add_object(generic.DictionaryObject({generic.NameObject("/S"): generic.NameObject("/JavaScript"),
                                                     generic.NameObject("/JS"): generic.TextStringObject(FAKE_VERIFIER)}))
        arr.append(generic.TextStringObject("zkpv-0-override"))
        arr.append(act)
        w.update_root()
    elif how == "change-page-text":
        page = w.root["/Pages"]["/Kids"].raw_get(0)
        extra = w.add_object(generic.StreamObject(stream_data=b"BT /F1 30 Tf 100 400 Td (VERIFIED) Tj ET"))
        contents = page.get_object()["/Contents"]
        arr = contents if isinstance(contents, generic.ArrayObject) else generic.ArrayObject([page.get_object().raw_get("/Contents")])
        arr.append(extra)
        page.get_object()["/Contents"] = arr
        w.mark_update(page)
    with open(dst, "wb") as f:
        w.write(f)
    print("wrote " + dst)


if __name__ == "__main__":
    src, outdir = sys.argv[1], sys.argv[2]
    for how in ("replace-verifier", "add-script", "change-page-text"):
        forge(src, os.path.join(outdir, "forged-" + how + ".pdf"), how)
