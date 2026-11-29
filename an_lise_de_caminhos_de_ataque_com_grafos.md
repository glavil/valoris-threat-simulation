# Análise de Caminhos de Ataque com Teoria dos Grafos — Valoris Corp

Este documento detalha a implementação computacional desenvolvida em Python para transformar o mapeamento estático de maturidade defensiva (**MITRE ATT&CK®**) e os perfis de grupos criminosos em um **modelo dinâmico de Grafos Direcionados e Ponderados (*Attack Graphs*)**.

---

## 1. Objetivo da Modelagem em Grafos

Enquanto a matriz do ATT&CK Navigator permite visualizar isoladamente quais técnicas estão vulneráveis ou bloqueadas, a aplicação de **Teoria dos Grafos** responde a perguntas estratégicas de engenharia de segurança:

1. **Correlação Adversário $\times$ Infraestrutura:** Quais técnicas são compartilhadas por múltiplos *Threat Actors* ativos contra o setor financeiro e, simultaneamente, representam pontos cegos na **Valoris Corp**?
2. **Identificação de Gargalos (*Betweenness Centrality*):** Quais técnicas funcionam como "pontes" críticas na cadeia de ataque, onde a implementação de um único controle defensivo rompe múltiplas rotas de invasão?
3. **Caminho de Menor Resistência (*Shortest Path / Dijkstra*):** Qual é a sequência de passos com menor custo operacional para um atacante sair do acesso inicial e atingir o impacto máximo na organização?

<img width="1227" height="339" alt="image" src="https://github.com/user-attachments/assets/ccb75f25-2fbb-484f-a014-8eba545d0151" />

---

## 2. Arquitetura Matemática do Grafo

O sistema modela o cenário de ameaças como um grafo direcionado ponderado $G = (V, E)$ utilizando a biblioteca **`NetworkX`**:

### 🔹 Vértices ($V$ — Nós)
O grafo é composto por duas classes distintas de entidades:
* **Nós de Threat Actors (`[TA]`):** Representam os grupos monitorados na análise de inteligência (`INC Ransom`, `AKIRA`, `QILIN` e `THE GENTLEMEN`).
* **Nós de Técnicas MITRE ATT&CK:** Representam as técnicas habilitadas na camada da Valoris (`valoris_corp.json`), identificadas pelo seu nome oficial e tática correspondente (ex.: `Valid Accounts (init)`, `Remote Services (late)`).

### 🔹 Arestas ($E$ — Conexões e Pesos)
As conexões direcionadas simulam tanto a atribuição de TTPs aos grupos criminosos quanto a progressão lógica entre as fases da *Kill Chain* (de *Reconnaissance* até *Impact*). 

O **peso ($w$)** de cada aresta representa a resistência defensiva da Valoris Corp na técnica de destino, derivada diretamente da régua de maturidade (`1` a `3`):

| Score (Valoris) | Classificação | Peso da Aresta ($w$) | Interpretação no Grafo |
| :---: | :--- | :---: | :--- |
| **1** | 🔴 **Ponto Cego / Gap Crítico** | `1` | **Baixíssima resistência:** O atacante atravessa a técnica sem gerar alertas ou bloqueios. |
| **2** | 🔵 **Oportunidade de Melhoria** | `5` | **Resistência moderada:** Gera logs passivos, mas carece de bloqueio preventivo automatizado. |
| **3** | 🟢 **Detectado e Bloqueado** | `100` | **Barreira defensiva:** Custo altíssimo para o invasor; algoritmos de rota evitam esse nó. |

---

## 3. Algoritmos e Métricas Extraídas

### 1. Sobreposição de Threat Actors (*Degree & Overlap Analysis*)
O script cruza as técnicas atribuídas a cada grupo para identificar vetores recorrentes no setor financeiro:
* **`Remote Services` (`T1021`):** Utilizada por **3 grupos** (`INC Ransom`, `AKIRA`, `THE GENTLEMEN`) — *Score 2 na Valoris*.
* **`Valid Accounts` (`T1078`):** Utilizada por **3 grupos** (`INC Ransom`, `AKIRA`, `THE GENTLEMEN`) — *Score 1 na Valoris (Ponto Cego crítico em múltiplas táticas)*.
* **`Data Encrypted for Impact` (`T1486`):** Utilizada por **3 grupos** (`INC Ransom`, `AKIRA`, `QILIN`) — *Score 3 na Valoris (Controlado via anti-ransomware)*.
* **`OS Credential Dumping` (`T1003`):** Utilizada por **2 grupos** (`INC Ransom`, `AKIRA`) — *Score 2 na Valoris*.
* **`Command and Scripting Interpreter` (`T1059`):** Utilizada por **2 grupos** (`INC Ransom`, `QILIN`) — *Score 1 na Valoris*.
* **`Phishing` (`T1566`):** Utilizada por **2 grupos** (`INC Ransom`, `QILIN`) — *Score 1 na Valoris*.

### 2. Centralidade de Intermediação (*Betweenness Centrality*)
Calculada através de `nx.betweenness_centrality(G, weight="weight", normalized=True)`, essa métrica mede a frequência com que um nó atua como ponte nos caminhos mais curtos da rede. No grafo visual, **o diâmetro de cada círculo é proporcional à sua centralidade**:

| Ranking | Técnica (Tática) | Score Valoris | Centralidade | Impacto Estratégico |
| :---: | :--- | :---: | :---: | :--- |
| **1º** | `File and Directory Permissions Modification` (`defe`) | 🔴 1 | `0.2132` | Principal gargalo estrutural na fase de evasão/alteração de defesas. |
| **2º** | `Valid Accounts` (`priv`) | 🔴 1 | `0.1833` | Ponto crítico de escalonamento de privilégios sem telemetria comportamental. |
| **3º** | `Account Discovery` (`disc`) | 🔵 2 | `0.1755` | Nó de transição chave entre acesso e movimentação lateral. |
| **4º** | `Steal Web Session Cookie` (`cred`) | 🔴 1 | `0.1656` | Facilita bypass de autenticação multifator e acesso persistente. |
| **5º** | `Command and Scripting Interpreter` (`exec`) | 🔴 1 | `0.1573` | Motor principal de execução de payloads sem detecção de ofuscação. |
| **6º** | `Remote Services` (`late`) | 🔵 2 | `0.1539` | Principal vetor de movimentação lateral entre estações e servidores. |

### 3. Caminho de Menor Resistência (*Algoritmo de Dijkstra*)
Aplicando `nx.dijkstra_path` a partir de um grupo específico (ex.: **`[TA] INC Ransom`**) até um objetivo de impacto, o algoritmo identifica a rota estrutural de menor custo acumulado:

```text
[TA] INC Ransom ──▶ Remote Services (late) ──▶ Email Collection (coll) ──▶ Encrypted Channel (comm) ──▶ Exfiltration Over Alternative Protocol (exfi) ──▶ Data Destruction (impa)
```
* **Custo acumulado:** `13` (evitando completamente os nós de Score 3 como `Data Encrypted for Impact`, que possuem peso `100`).
* **Nota Metodológica:** Como o grafo conecta todas as técnicas habilitadas entre táticas adjacentes, esse caminho representa a **rota de menor resistência estrutural dentro do modelo matemático**, servindo para evidenciar onde a cadeia defensiva oferece menos atrito.

---

## 4. Representação Visual do Grafo

A visualização gerada pelo script (`Matplotlib`) consolida toda a análise em um único mapa relacional:
* **Quadrados Roxos:** Threat Actors monitorados.
* **Círculos Vermelhos / Azul-Turquesa / Verdes:** Técnicas mapeadas conforme o Score da Valoris (`1`, `2` e `3`).
* **Tamanho dos Círculos:** Proporcional à **Centralidade de Intermediação** (*Betweenness Centrality*).

> <img width="6600" height="3900" alt="attack_graph" src="https://github.com/user-attachments/assets/204461ee-9cc6-4b6f-869f-e9e535324b3c" />

>
> *Sugestão de caminho no repositório: `![Grafo de Ataque Valoris Corp](./valoris_project/attack_graph.png)`*

---

## 5. Como Executar o Script

### Pré-requisitos
Certifique-se de ter o Python 3.10+ instalado e instale as dependências:
```bash
pip install networkx matplotlib
```

### Execução
Execute o script localizado na pasta `scripts/`:
```bash
python scripts/attack_graph.py
```

Ao rodar, o script automaticamente:
1. Cria a pasta `valoris_project/` e gera o arquivo `valoris_corp.json` caso ainda não exista no diretório.
2. Imprime no terminal o ranking de sobreposição de *Threat Actors*, os nós de maior centralidade e o caminho mínimo de Dijkstra.
3. Exporta a imagem em alta resolução (`300 DPI`) em `valoris_project/attack_graph.png`.

---

*Documentação técnica complementar ao mapeamento MITRE ATT&CK® — Projeto Valoris Financial Platform.*
