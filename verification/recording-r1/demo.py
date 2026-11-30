import json,pathlib,subprocess,sys
mode=sys.argv[1];base=pathlib.Path(sys.argv[2]) if len(sys.argv)>2 else pathlib.Path(__file__).parent
out=base/(mode+"-run")
q=subprocess.run([sys.executable,"-B",str(pathlib.Path(__file__).with_name("contract.py")),str(out),mode],capture_output=True)
out.mkdir(parents=True,exist_ok=True);(out/"stdout.log").write_bytes(q.stdout);(out/"stderr.log").write_bytes(q.stderr)
r=json.loads((out/"results.json").read_text());rows={x["name"]:x for x in r["results"]}
if mode=="safe":
 print("Valid nonce accepted:",rows["valid_current_nonce"]["passed"])
 print("Duplicate Accept rejected:",rows["reject_duplicate-accept"]["passed"])
 print("Two redirects use fresh keys:",rows["two_redirects_fresh_nonces"]["passed"])
else:
 a=rows["reject_case"]["observed"];b=rows["app_rejects_case_changed_accept"]["observed"]
 print("Accept matches current nonce exactly:",a["accept_exact_match"])
 print("Direct connection accepted:",a["connected"])
 print("Direct application frames sent:",a["application_frames"])
 print("App on_open called:",b["connected"])
 print("App application frames sent:",b["application_frames"])
print("Result:","PASS" if not r["failed"] else "FAIL")
raise SystemExit(q.returncode)
