import json, subprocess, collections

def tsv(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    rows = []
    for l in out.splitlines():
        if not l.strip():
            continue
        r = l.split("\t")
        rows.append(r + [""] * (3 - len(r)))
    return rows

rep = json.load(open("live_out.pcap.report.json"))
flows = {(f["src_ip"], f["src_port"], f["dst_port"]): f for f in rep["flows"]}

# ---- TLS: SNI accuracy ----
tls = tsv(["tshark", "-r", "live.pcap", "-Y",
           "tls.handshake.type == 1 && tcp.dstport == 443", "-T", "fields",
           "-e", "ip.src", "-e", "tcp.srcport",
           "-e", "tls.handshake.extensions_server_name"])
ok = wrong = missed = noflow = 0
problems = []
for ip, sp, sni in tls:
    if not sni:
        continue
    f = flows.get((ip, int(sp), 443))
    if f is None:
        noflow += 1; problems.append(("no flow", sni, ""))
    elif f["sni"] == sni:
        ok += 1
    elif f["sni"] == "":
        missed += 1; problems.append(("missed", sni, ""))
    else:
        wrong += 1; problems.append(("wrong", sni, f["sni"]))
total = ok + wrong + missed + noflow
print(f"TLS ClientHellos with SNI (tshark): {total}")
print(f"  exact match: {ok}   wrong: {wrong}   missed: {missed}   no flow: {noflow}")
if total:
    print(f"  accuracy: {100.0 * ok / total:.1f}%")
for p in problems:
    print("  ", p)

# ---- Plain HTTP: Host + label ----
http = tsv(["tshark", "-r", "live.pcap", "-Y",
            "http.request && tcp.dstport == 80", "-T", "fields",
            "-e", "ip.src", "-e", "tcp.srcport", "-e", "http.host"])
labels = collections.Counter()
host_ok = 0
for ip, sp, host in http:
    f = flows.get((ip, int(sp), 80))
    if f is None:
        continue
    labels[f["app"]] += 1
    if f["sni"] == host:
        host_ok += 1
print(f"\nHTTP requests (tshark): {len(http)}   Host matched: {host_ok}")
print("  engine labels for port-80 flows:", dict(labels))
