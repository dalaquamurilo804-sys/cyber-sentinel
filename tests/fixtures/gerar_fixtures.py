"""Gera os dados de TESTE do painel (fictícios, só para validar o software).

Não são resultados de experimento: as mensagens são genéricas e os números
saem de um gerador com semente fixa. Rode: python tests/fixtures/gerar_fixtures.py
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
T0 = datetime(2026, 10, 18, 14, 0, 0, tzinfo=timezone.utc)
SRC, DST = "10.10.0.66", "10.10.0.20"
rnd = random.Random(42)
snort, cowrie = [], []


def fast(t, sid, msg, prio, src, dst, dport=None, proto="TCP"):
    sp = f":{rnd.randint(30000, 60000)}" if dport else ""
    dp = f":{dport}" if dport else ""
    snort.append((t, f"{t:%m/%d/%y-%H:%M:%S.%f}  [**] [1:{sid}:1] {msg} [**] "
                     f"[Classification: Teste] [Priority: {prio}] {{{proto}}} {src}{sp} -> {dst}{dp}"))


def cw(t, eventid, src, session, **kw):
    d = {"eventid": eventid, "timestamp": t.isoformat().replace("+00:00", "Z"), "src_ip": src,
         "session": session, "sensor": "cowrie-teste", **kw}
    cowrie.append((t, json.dumps(d, ensure_ascii=False)))


def session(t, src, n_logins, sess):
    cw(t, "cowrie.session.connect", src, sess, dst_ip=DST, dst_port=22, src_port=rnd.randint(30000, 60000))
    t += timedelta(seconds=0.3)
    cw(t, "cowrie.client.version", src, sess, version="SSH-2.0-cliente_teste")
    for i in range(n_logins):
        t += timedelta(seconds=rnd.uniform(0.4, 1.2))
        cw(t, "cowrie.login.failed", src, sess, username="teste", password=f"senha{i:03d}")
    t += timedelta(seconds=0.5)
    cw(t, "cowrie.session.closed", src, sess, duration=round(n_logins * 0.8 + 0.8, 2))
    return t


scenarios = []
# Três janelas de teste, com início, fim e volumes diferentes.
for k, (start_min, dur_s, n_snort, n_sess, first_s, first_c) in enumerate(
        [(0, 240, 40, 12, 3.1, 0.4), (20, 90, 25, 3, 0.6, 7.5), (40, 300, 6, 4, 12.0, 2.2)], 1):
    st = T0 + timedelta(minutes=start_min)
    scenarios.append({"id": f"C{k}", "nome": f"Cenário {k} (teste)", "ip_origem": SRC,
                      "inicio": st.isoformat().replace("+00:00", "Z"),
                      "fim": (st + timedelta(seconds=dur_s)).isoformat().replace("+00:00", "Z")})
    for i in range(n_snort):
        t = st + timedelta(seconds=first_s + (dur_s - first_s - 2) * (i / max(n_snort - 1, 1)) ** 1.4)
        fast(t, 1000000 + k, f"Regra local de teste {1000000 + k}", 2, SRC, DST, 22)
    t = st + timedelta(seconds=first_c)
    for j in range(n_sess):
        t = session(t, SRC, rnd.randint(2, 8), f"t{k}{j:03d}") + timedelta(seconds=rnd.uniform(1, 8))

# Ruído fora dos cenários: alertas só do Snort, de baixa prioridade (devem ser descartados
# na integração), um alerta de prioridade 1 (deve continuar como falso positivo) e uma
# conexão de verificação que chega ao honeypot (falso positivo do Cowrie).
for m in range(0, 60, 3):
    fast(T0 + timedelta(minutes=m, seconds=rnd.uniform(0, 50)), 1000010, "Regra local de teste 1000010",
         3, "10.10.0.1", DST, proto="ICMP")
for m in (8, 31, 52):
    for i in range(rnd.randint(3, 6)):
        fast(T0 + timedelta(minutes=m, seconds=i * 2.5), 1000011, "Regra local de teste 1000011",
             2, "10.10.0.10", DST, rnd.choice([80, 443, 8080]))
fast(T0 + timedelta(minutes=15, seconds=12), 1000012, "Regra local de teste 1000012", 1, "10.10.0.10", DST, 873)
for m in (12, 47):
    session(T0 + timedelta(minutes=m), "10.10.0.10", 0, f"mon{m}")

(HERE / "snort_alert_fast.txt").write_text("\n".join(l for _, l in sorted(snort)) + "\n", encoding="utf-8")
(HERE / "cowrie.json").write_text("\n".join(l for _, l in sorted(cowrie)) + "\n", encoding="utf-8")
(HERE / "cenarios.exemplo.json").write_text(
    json.dumps({"_aviso": "DADOS DE TESTE FICTÍCIOS - não usar como resultado", "cenarios": scenarios},
               ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"{len(snort)} linhas Snort, {len(cowrie)} linhas Cowrie, {len(scenarios)} cenários")
