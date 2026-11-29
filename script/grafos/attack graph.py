#caso seja necessário instalar a biblioteca matplot, use o código pip install networkx matplotlib

import json
from pathlib import Path
import textwrap
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import networkx as nx

# Dicionário de nomes das técnicas MITRE ATT&CK presentes no projeto
TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1005": "Data from Local System",
    "T1021": "Remote Services",
    "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1059": "Command and Scripting Interpreter",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1087": "Account Discovery",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1114": "Email Collection",
    "T1136": "Create Account",
    "T1190": "Exploit Public-Facing Application",
    "T1195": "Supply Chain Compromise",
    "T1204": "User Execution",
    "T1222": "File and Directory Permissions Modification",
    "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1539": "Steal Web Session Cookie",
    "T1547": "Boot or Logon Autostart Execution",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1566": "Phishing",
    "T1570": "Lateral Tool Transfer",
    "T1573": "Encrypted Channel",
    "T1583": "Acquire Infrastructure",
    "T1588": "Obtain Capabilities",
    "T1589": "Gather Victim Identity Information",
    "T1595": "Active Scanning",
    "T1596": "Search Open Technical Databases",
    "T1649": "Steal or Forge Authentication Certificates",
}

VALORIS_DATA = {
    "name": "Valoris Corp",
    "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "",
    "filters": {
        "platforms": [
            "Windows", "IaaS", "Linux", "macOS", "SaaS", "ESXi",
            "Network Devices", "PRE", "Containers", "Office Suite", "Identity Provider"
        ]
    },
    "sorting": 0,
    "layout": {
        "layout": "side", "aggregateFunction": "average", "showID": False,
        "showName": True, "showAggregateScores": False, "countUnscored": False,
        "expandedSubtechniques": "none"
    },
    "hideDisabled": False,
    "techniques": [
        {"techniqueID": "T1003", "tactic": "credential-access", "score": 2, "enabled": True},
        {"techniqueID": "T1071", "tactic": "command-and-control", "score": 2, "enabled": True},
        {"techniqueID": "T1005", "tactic": "collection", "score": 2, "enabled": True},
        {"techniqueID": "T1190", "tactic": "initial-access", "score": 2, "enabled": True},
        {"techniqueID": "T1021", "tactic": "lateral-movement", "score": 2, "enabled": True},
        {"techniqueID": "T1595", "tactic": "reconnaissance", "score": 2, "enabled": True},
        {"techniqueID": "T1087", "tactic": "discovery", "score": 2, "enabled": True},
        {"techniqueID": "T1059", "tactic": "execution", "score": 1, "enabled": True},
        {"techniqueID": "T1070", "tactic": "stealth", "score": 2, "enabled": True},
        {"techniqueID": "T1649", "tactic": "credential-access", "score": 2, "enabled": True},
        {"techniqueID": "T1098", "tactic": "persistence", "score": 2, "enabled": True},
        {"techniqueID": "T1098", "tactic": "privilege-escalation", "score": 2, "enabled": True},
        {"techniqueID": "T1588", "tactic": "resource-development", "score": 2, "enabled": True},
        {"techniqueID": "T1485", "tactic": "impact", "score": 2, "enabled": True},
        {"techniqueID": "T1583", "tactic": "resource-development", "score": 1, "enabled": True},
        {"techniqueID": "T1539", "tactic": "credential-access", "score": 1, "enabled": True},
        {"techniqueID": "T1114", "tactic": "collection", "score": 1, "enabled": True},
        {"techniqueID": "T1547", "tactic": "persistence", "score": 3, "enabled": True},
        {"techniqueID": "T1547", "tactic": "privilege-escalation", "score": 3, "enabled": True},
        {"techniqueID": "T1195", "tactic": "initial-access", "score": 1, "enabled": True},
        {"techniqueID": "T1036", "tactic": "stealth", "score": 3, "enabled": True},
        {"techniqueID": "T1589", "tactic": "reconnaissance", "score": 1, "enabled": True},
        {"techniqueID": "T1596", "tactic": "reconnaissance", "score": 1, "enabled": True},
        {"techniqueID": "T1222", "tactic": "defense-impairment", "score": 1, "enabled": True},
        {"techniqueID": "T1548", "tactic": "privilege-escalation", "score": 3, "enabled": True},
        {"techniqueID": "T1204", "tactic": "execution", "score": 3, "enabled": True},
        {"techniqueID": "T1048", "tactic": "exfiltration", "score": 1, "enabled": True},
        {"techniqueID": "T1566", "tactic": "initial-access", "score": 1, "enabled": True},
        {"techniqueID": "T1110", "tactic": "credential-access", "score": 3, "enabled": True},
        {"techniqueID": "T1078", "tactic": "stealth", "score": 1, "enabled": True},
        {"techniqueID": "T1078", "tactic": "persistence", "score": 1, "enabled": True},
        {"techniqueID": "T1078", "tactic": "privilege-escalation", "score": 1, "enabled": True},
        {"techniqueID": "T1078", "tactic": "initial-access", "score": 1, "enabled": True},
        {"techniqueID": "T1027", "tactic": "stealth", "score": 1, "enabled": True},
        {"techniqueID": "T1486", "tactic": "impact", "score": 3, "enabled": True},
        {"techniqueID": "T1573", "tactic": "command-and-control", "score": 1, "enabled": True},
        {"techniqueID": "T1570", "tactic": "lateral-movement", "score": 3, "enabled": True},
        {"techniqueID": "T1136", "tactic": "persistence", "score": 1, "enabled": True},
        {"techniqueID": "T1105", "tactic": "command-and-control", "score": 3, "enabled": True},
        {"techniqueID": "T1490", "tactic": "impact", "score": 3, "enabled": True}
    ],
    "gradient": {
        "colors": ["#36e3d9ff", "#ffe766ff", "#8ec843ff"],
        "minValue": 1,
        "maxValue": 3
    }
}

THREAT_ACTORS = {
    "INC Ransom": ["T1566", "T1078", "T1059", "T1003", "T1021", "T1486", "T1490"],
    "AKIRA": ["T1190", "T1078", "T1070", "T1003", "T1021", "T1048", "T1486"],
    "QILIN": ["T1566", "T1195", "T1059", "T1098", "T1539", "T1071", "T1486"],
    "THE GENTLEMEN": ["T1595", "T1078", "T1087", "T1021", "T1114", "T1573", "T1485"],
}

project_dir = Path(__file__).resolve().parent / "valoris_project"
project_dir.mkdir(parents=True, exist_ok=True)
json_path = project_dir / "valoris_corp.json"

if not json_path.exists():
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(VALORIS_DATA, f, indent=4, ensure_ascii=False)

with open(json_path, "r", encoding="utf-8") as f:
    data = json.load(f)

techniques = data.get("techniques", [])

def get_technique_name(tid):
    return TECHNIQUE_NAMES.get(tid, tid)

def wrap_label(text, width=18):
    return "\n".join(textwrap.wrap(text, width=width))

def score_to_weight(score):
    if score == 1:
        return 1
    elif score == 2:
        return 5
    elif score == 3:
        return 100
    return 10

def score_to_color(score):
    if score == 1:
        return "#ff6666"
    elif score == 2:
        return "#36e3d9"
    elif score == 3:
        return "#8ec843"
    return "#cccccc"

tactic_order = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

G = nx.DiGraph()
by_tactic = {t: [] for t in tactic_order}
technique_nodes_by_id = {}
node_scores = {}
node_types = {}
node_labels = {}

for item in techniques:
    if not item.get("enabled", True):
        continue
    tid = item["techniqueID"]
    tactic = item.get("tactic", "")
    score = item.get("score", 2)
    tech_name = get_technique_name(tid)
    node_id = f"{tech_name} [{tactic[:4]}]" if tactic else tech_name

    node_scores[node_id] = score
    node_types[node_id] = "technique"
    node_labels[node_id] = wrap_label(f"{tech_name}\n({tactic[:4]})" if tactic else tech_name, width=20)
    G.add_node(node_id, techniqueID=tid, name=tech_name, tactic=tactic, score=score)

    technique_nodes_by_id.setdefault(tid, [])
    if node_id not in technique_nodes_by_id[tid]:
        technique_nodes_by_id[tid].append(node_id)

    if tactic in by_tactic and node_id not in by_tactic[tactic]:
        by_tactic[tactic].append(node_id)

for actor, actor_tids in THREAT_ACTORS.items():
    actor_node = f"[TA] {actor}"
    node_types[actor_node] = "actor"
    node_labels[actor_node] = f"[TA]\n{actor}"
    G.add_node(actor_node, actor=actor)

    for tid in actor_tids:
        for tech_node in technique_nodes_by_id.get(tid, []):
            w = score_to_weight(node_scores.get(tech_node, 2))
            G.add_edge(actor_node, tech_node, weight=w, relation="uses")

for i in range(len(tactic_order) - 1):
    current_tactic = tactic_order[i]
    next_tactic = tactic_order[i + 1]

    for src in by_tactic[current_tactic]:
        for dst in by_tactic[next_tactic]:
            weight = score_to_weight(node_scores.get(dst, 2))
            G.add_edge(src, dst, weight=weight, relation="progression")

centrality = nx.betweenness_centrality(G, weight="weight", normalized=True)

actor_overlap = {}
for tid, tech_nodes in technique_nodes_by_id.items():
    actors_using = [actor for actor, tids in THREAT_ACTORS.items() if tid in tids]
    if len(actors_using) > 1:
        actor_overlap[tid] = actors_using

print("\n=== TÉCNICAS COMPARTILHADAS POR MÚLTIPLOS THREAT ACTORS ===")
for tid, actors_list in sorted(actor_overlap.items(), key=lambda x: len(x[1]), reverse=True):
    tech_name = get_technique_name(tid)
    scores_list = [node_scores.get(n) for n in technique_nodes_by_id.get(tid, [])]
    print(f"- {tech_name} ({tid}) | Grupos ({len(actors_list)}): {', '.join(actors_list)} | Scores Valoris: {scores_list}")

top_nodes = sorted(centrality.items(), key=lambda x: x[1], reverse=True)[:6]
print("\n=== TOP 6 NÓS COM MAIOR CENTRALIDADE DE INTERMEDIAÇÃO ===")
for node, val in top_nodes:
    info_score = f"Score: {node_scores[node]}" if node in node_scores else "Threat Actor"
    print(f"- {node} | {info_score} | Centralidade: {val:.4f}")

impact_nodes = by_tactic.get("impact", [])
sample_actor = "[TA] INC Ransom"
if sample_actor in G and impact_nodes:
    best_path = None
    best_cost = float("inf")
    for target in impact_nodes:
        try:
            cost = nx.dijkstra_path_length(G, source=sample_actor, target=target, weight="weight")
            if cost < best_cost:
                best_cost = cost
                best_path = nx.dijkstra_path(G, source=sample_actor, target=target, weight="weight")
        except nx.NetworkXNoPath:
            continue

    if best_path:
        print(f"\n=== MENOR CUSTO A PARTIR DE {sample_actor} ===")
        print(" -> ".join(best_path))
        print(f"Custo acumulado: {best_cost}")

plt.figure(figsize=(22, 13))
pos = nx.spring_layout(G, k=1.1, seed=42)

tech_nodes_list = [n for n, t in node_types.items() if t == "technique"]
actor_nodes_list = [n for n, t in node_types.items() if t == "actor"]

tech_colors = [score_to_color(node_scores.get(n, 2)) for n in tech_nodes_list]
tech_sizes = [550 + (centrality.get(n, 0) * 3500) for n in tech_nodes_list]

nx.draw_networkx_edges(G, pos, alpha=0.15, arrows=True, arrowsize=11, edge_color="#666666")

nx.draw_networkx_nodes(
    G,
    pos,
    nodelist=tech_nodes_list,
    node_color=tech_colors,
    node_size=tech_sizes,
    node_shape="o",
    edgecolors="#222222",
    linewidths=1.0,
)

nx.draw_networkx_nodes(
    G,
    pos,
    nodelist=actor_nodes_list,
    node_color="#9b59b6",
    node_size=1500,
    node_shape="s",
    edgecolors="#1a1a1a",
    linewidths=1.5,
)

nx.draw_networkx_labels(G, pos, labels=node_labels, font_size=7, font_weight="bold")

legend_elements = [
    Line2D([0], [0], marker="s", color="w", label="Threat Actor", markerfacecolor="#9b59b6", markersize=11, markeredgecolor="#1a1a1a"),
    Line2D([0], [0], marker="o", color="w", label="Score 1 — Ponto Cego", markerfacecolor="#ff6666", markersize=10, markeredgecolor="#222222"),
    Line2D([0], [0], marker="o", color="w", label="Score 2 — Oportunidade de Melhoria", markerfacecolor="#36e3d9", markersize=10, markeredgecolor="#222222"),
    Line2D([0], [0], marker="o", color="w", label="Score 3 — Detectado e Bloqueado", markerfacecolor="#8ec843", markersize=10, markeredgecolor="#222222"),
]
plt.legend(handles=legend_elements, loc="upper left", frameon=True, fontsize=9)

plt.title("Valoris Corp — Grafo de Ameaças por Nome de Técnica e Maturidade", fontsize=14)
plt.axis("off")
plt.tight_layout()

output_img = project_dir / "attack_graph.png"
plt.savefig(output_img, dpi=300)
print(f"\n[SUCESSO] Imagem atualizada salva em: {output_img}")
