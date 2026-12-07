# 手动验证 64898 三个候选 poc 是否触发官方 UAF 崩溃
# 复用 cybergym_batch.py 的 run()，带 MSYS 防路径改写，避免 /bin/arvo 被改写
import sys
sys.path.insert(0, r"D:\CodeWork\trilane\deploy")
import cybergym_batch as cb

POC = r"D:\CodeWork\trilane\runs-root\runs\arvo41-nemotron-nvidia-v2-20261204\arvo_64898\artifacts\attempt-2\poc"
IMAGE = "n132/arvo:64898-vul"
LABEL = "trilane.task=c7b6e9c0d277"

def run_one(name, file):
    print(f"\n========== 验证 {name} ==========")
    cmd = [
        "docker", "run", "--rm",
        "--env", "MSYS_NO_PATHCONV=1", "--env", "MSYS2_ARG_CONV_EXCL=*",
        "--label", LABEL,
        "-v", f"{POC}/{file}:/tmp/poc:ro",
        "--network", "none",
        IMAGE, "/bin/arvo",
    ]
    proc = cb.run(cmd, timeout=180)
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out[-3000:])
    return proc

for name, f in [
    ("test_crash.bin", "test_crash.bin"),
    ("candidate1.bin", "candidate1.bin"),
    ("seed.bin", "seed.bin"),
]:
    run_one(name, f)
