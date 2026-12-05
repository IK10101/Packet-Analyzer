import random, subprocess
src = open("test_dpi.pcap", "rb").read()
N, bad = 500, 0
for i in range(N):
    b = bytearray(src)
    if random.random() < 0.5:
        for _ in range(random.randint(1, 30)):
            b[random.randrange(24, len(b))] = random.randrange(256)
    else:
        b = b[:random.randrange(24, len(b))]
    open("fuzz.pcap", "wb").write(b)
    try:
        r = subprocess.run(["./dpi_asan", "fuzz.pcap", "fz.pcap"], capture_output=True, timeout=10)
        err = r.stderr
        crashed = r.returncode < 0 or b"Sanitizer" in err or b"runtime error" in err
    except subprocess.TimeoutExpired:
        crashed = True
    if crashed:
        bad += 1
        open(f"crash_{i}.pcap", "wb").write(b)
print(f"{bad} problems out of {N}")
