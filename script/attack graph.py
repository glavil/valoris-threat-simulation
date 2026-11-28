import json
from pathlib import Path
import matplotlib.pyplot as plt
import networkx as nx


# 1. Carregar o JSON da camada da Valoris
base_dir = Path(__file__).resolve().parent.parent
json_path = base_dir / "valoris_corp.json"

with open(json_path, "r", encoding="utf-8") as f:
    data = json.load(f)

techniques = data.get("techniques", [])

# 2. Definir peso da aresta (custo para o atacante) e cor do nó pelo score
# Score 1 (ponto cego) -> custo baixo (1) -> vermelho
# Score 2 (parcial / oportunidade) -> custo médio (5) -> amarelo/azul
# Score 3 (bloqueado) -> custo alto (100) -> verde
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
        return "#5dade2"  # destaque para oportunidade de melhoria
    elif score == 3:
        return "#8ec843"
    return "#cccccc"


# Ordem lógica das táticas para conectar os nós ao longo da cadeia de ataque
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

# Agrupar técnicas por tática (evitando duplicatas exatas de nó no mesmo fluxo)
by_tactic = {t: [] for t in tactic_order}
node_scores = {}

for item in techniques:
    if not item.get("enabled", True):
        continue
    tid = item["techniqueID"]
    tactic = item.get("tactic", "")
    score = item.get("score", 2)
    node_id = f"{tid}\n({tactic[:4]})" if tactic else tid

    node_scores[node_id] = score
    G.add_node(node_id, techniqueID=tid, tactic=tactic, score=score)

    if tactic in by_tactic and node_id not in by_tactic[tactic]:
        by_tactic[tactic].append(node_id)

# Conectar técnicas de táticas consecutivas com peso baseado no score do destino
for i in range(len(tactic_order) - 1):
    current_tactic = tactic_order[i]
    next_tactic = tactic_order[i + 1]

    sources = by_tactic[current_tactic]
    targets = by_tactic[next_tactic]

    for src in sources:
        for dst in targets:
            weight = score_to_weight(node_scores.get(dst, 2))
            G.add_edge(src, dst, weight=weight)

# 3. Calcular centralidade de intermediação (técnicas que conectam mais caminhos)
centrality = nx.betweenness_centrality(G, weight="weight", normalized=True)
top_nodes = sorted(centrality.items(), key=lambda x: x[1], reverse=True)[:5]

print("=== TOP 5 NÓS COM MAIOR CENTRALIDADE DE INTERMEDIAÇÃO ===")
for node, val in top_nodes:
    print(f"- {node.replace(chr(10), ' ')} | Score: {node_scores.get(node)} | Centralidade: {val:.4f}")

# Exemplo de caminho mínimo entre um nó inicial e um nó final existente no grafo
nodes_list = list(G.nodes())
if len(nodes_list) >= 2:
    start_node = nodes_list[0]
    end_node = nodes_list[-1]
    try:
        shortest_path = nx.dijkstra_path(G, source=start_node, target=end_node, weight="weight")
        total_cost = nx.dijkstra_path_length(G, source=start_node, target=end_node, weight="weight")
        print("\n=== CAMINHO DE MENOR RESISTÊNCIA (EXEMPLO) ===")
        print(" -> ".join([n.replace("\n", " ") for n in shortest_path]))
        print(f"Custo acumulado do caminho: {total_cost}")
    except nx.NetworkXNoPath:
        print("\nNão há caminho conectado entre os nós inicial e final selecionados.")

# 4. Gerar visualização gráfica para o GitHub
plt.figure(figsize=(16, 10))
pos = nx.spring_layout(G, k=0.6, seed=42)

colors = [score_to_color(node_scores.get(n, 2)) for n in G.nodes()]
sizes = [400 + (centrality.get(n, 0) * 3500) for n in G.nodes()]

nx.draw_networkx_edges(G, pos, alpha=0.18, arrows=True, arrowsize=10, edge_color="#666666")
nx.draw_networkx_nodes(
    G,
    pos,
    node_color=colors,
    node_size=sizes,
    edgecolors="#222222",
    linewidths=1.0,
)
nx.draw_networkx_labels(G, pos, font_size=7, font_weight="bold")

plt.title("Valoris Corp — Grafo de Técnicas MITRE ATT&CK por Maturidade e Centralidade", fontsize=14)
plt.axis("off")
plt.tight_layout()

output_img = base_dir / "assets" / "attack_graph.png"
output_img.parent.mkdir(parents=True, exist_ok=True)
plt.savefig(output_img, dpi=300)
print(f"\nImagem salva em: {output_img}")
