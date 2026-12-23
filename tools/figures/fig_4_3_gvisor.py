"""Figure 4.3: how the sandbox is isolated. All values come from tools/sandbox/modgate-sandbox-run and
tools/setup_sandbox.sh (build_spec, runsc_argv, limits) and from sandbox/gvisor.py."""
from __future__ import annotations

from gv import GRAYS, accent, cluster, new, plain, render


def main() -> list:
    g = new("TB", nodesep="0.30", ranksep="0.40")

    user = cluster(g, "user", "Ayrıcalıksız kullanıcı (root değil)")
    accent(user, "modgate", "ModGate süreci\nsandbox/gvisor.py: sudo -n <sarmalayıcı>")
    g.subgraph(user)

    root = cluster(g, "root", "root sahipli, tek geçit")
    plain(root, "sudoers", "sudoers kuralı (visudo ile doğrulanır)\nyalnızca bu tek program, parolasız")
    plain(root, "wrapper", "modgate-sandbox-run (root:root 0755)\n"
                           "çağıranı, dosya yolunu ve SHA-256'yı doğrular\n"
                           "OCI spesifikasyonunu kendisi üretir (çağırandan almaz)\n"
                           "yalnızca sabit çıktı adlarını geri kopyalar")
    g.subgraph(root)

    sb = cluster(g, "sb", "gVisor (runsc)")
    plain(sb, "runsc", "runsc run --network=none --strace\n(strace sistem çağrıları listesi sabit)")
    plain(sb, "guest", "Konuk program: uid/gid 65534\nyetki (capability) yok, noNewPrivileges\n"
                       "salt okunur kök dosya sistemi\n/tmp: tmpfs 256 MiB, noexec\n"
                       "/input salt okunur · /output yalnız report.json,\nmodel.safetensors, strace.log")
    g.subgraph(sb)

    limits = cluster(g, "limits", "Sınırlar")
    plain(limits, "net", "Ağ kapalı\n(ağ ad alanı boş, --network=none)")
    plain(limits, "cg", "cgroup /modgate/<kap>\nbellek 2048 MiB (en çok 5120), takas = bellek\nsüreç sayısı 256")
    plain(limits, "rl", "rlimit: açık dosya 1024, core 0\nzaman aşımı ≤ 300 s, girdi ≤ 4 GiB")
    plain(limits, "tr", "strace kaydı\nexecve, connect, openat, unlink, ptrace, ...\n"
                         "konuk süreçten bağımsız, host'a kopyalanır")
    g.subgraph(limits)

    g.edge("modgate", "sudoers", label="sudo -n")
    g.edge("sudoers", "wrapper")
    g.edge("wrapper", "runsc", label="OCI paketi\n(yalnız kendi ürettiği)")
    g.edge("runsc", "guest")
    for node in ("net", "cg", "rl", "tr"):
        g.edge("guest", node, style="dashed", arrowhead="none", color=GRAYS[1])
    g.edge("wrapper", "modgate", label="result.json, report.json,\nsafetensors, strace.log", style="dashed",
           constraint="false")
    return render(g, "fig_4_3_gvisor")


if __name__ == "__main__":
    print(*main(), sep="\n")
