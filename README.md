# 🛡️ Valoris Financial Platform — Threat Intelligence, Maturidade Defensiva e Análise de Caminhos de Ataque (MITRE ATT&CK® & Teoria dos Grafos)

> **Domínio:** Setor Financeiro / Fintech & Digital Banking  
> **Arquitetura Avaliada:** Híbrida (Windows Active Directory On-Premises + AWS Cloud & SaaS)  
> **Frameworks & Ferramentas:** MITRE ATT&CK® Enterprise (v20), ATT&CK Navigator, VenariX (CTI), Python (`NetworkX` & `Matplotlib`)  
> **Status:** Concluído / Portfólio de Cyber Threat Intelligence & Engenharia de Detecção

---

## 📌 1. Visão Geral e Contexto do Projeto

Este repositório documenta um estudo completo de **Avaliação de Postura Defensiva (*Security Posture Assessment*)**, **Inteligência de Ameaças Cibernéticas (*Cyber Threat Intelligence* - CTI)** e **Modelagem Matemática de Caminhos de Ataque** aplicado à **Valoris Financial Platform**.

O objetivo central do projeto foi responder a três perguntas críticas de segurança corporativa:
1. **Quais grupos cibercriminosos e técnicas representam ameaça real** para instituições financeiras de médio porte atuantes na América do Sul?
2. **Onde estão os *gaps* e oportunidades de melhoria** na arquitetura híbrida da Valoris frente a essas técnicas?
3. **Quais pontos da infraestrutura funcionam como gargalos estruturais** nos caminhos de menor resistência até o impacto final, permitindo priorizar investimentos de defesa com base em evidências?

Para responder a essas questões, o projeto combinou **mapeamento tático no MITRE ATT&CK Navigator** com **análise computacional baseada em Teoria dos Grafos (Python)**.

---

## 🏢 2. Apresentação da Empresa: Valoris Financial Platform

A **Valoris Financial Platform** é uma instituição financeira de médio porte, nativa digital (*fintech* / banco digital), focada em crédito automatizado, pagamentos instantâneos, gestão de contas corporativas (PJ/PF) e plataforma de investimentos.

Por operar em um ambiente altamente regulado e lidar diariamente com transações financeiras críticas e dados sensíveis de clientes, a resiliência operacional e a detecção precoce de intrusões são requisitos essenciais de negócio.

### 📐 Dimensão e Arquitetura Tecnológica
* **Porte Operacional:** Aproximadamente 1.200 colaboradores distribuídos entre engenharia de software, operações financeiras, atendimento e suporte corporativo.
* **Ambiente Corporativo (*On-Premises*):** Gestão de identidades centralizada em **Windows Active Directory (AD)**, estações de trabalho Windows e servidores internos.
* **Ambiente em Nuvem (*Cloud & SaaS*):** APIs bancárias, microsserviços Linux e bancos de dados hospedados na **Amazon Web Services (AWS)**, integrados a plataformas SaaS corporativas.

---

## 🎯 3. Escala de Avaliação de Maturidade Defensiva (1 a 3)

A postura interna da Valoris foi estruturada na camada **`valoris_corp.json`** do MITRE ATT&CK Navigator utilizando uma escala padronizada de **1 a 3**, calibrada visualmente no *Scoring Gradient* do Navigator para evitar distorções de leitura:

| Score | Cor no Navigator | Classificação | Definição Técnica na Valoris |
| :---: | :---: | :--- | :--- |
| **1** | 🔴 **Vermelho (`#ff6666`)** | **Ponto Cego / Gap Crítico** | Ausência de telemetria relevante ou de controles preventivos ativos. Representa vetor de baixa resistência para o adversário. |
| **2** | 🟦 **Turquesa / Amarelo (`#36e3d9` / `#ffe766`)** | **Oportunidade de Melhoria (Detecção Parcial)** | Eventos são registrados em log (Sysmon, Windows Event Logs, AWS CloudTrail), mas ainda carecem de correlação automatizada no SIEM ou bloqueio preventivo em tempo real. |
| **3** | 🟢 **Verde (`#8ec843`)** | **Detectado e Bloqueado (Maduro)** | Controles preventivos e automatizados ativos (EDR com bloqueio comportamental, WAF, políticas restritivas de GPO/UAC e proteção anti-ransomware). |

---

## 🔍 4. O Que Foi Realizado: Etapa 1 — Threat Intelligence & MITRE ATT&CK

A primeira frente do trabalho seguiu uma metodologia estruturada em 5 fases (detalhada também em [`METODOLOGIA_ANALISE.md`](./METODOLOGIA_ANALISE.md)):

1. **Filtragem Georreferenciada e Setorial (VenariX):**
   * Delimitação de incidentes reais ocorridos na **América do Sul**, no setor **`Financials`**, entre **`01/01/2026` e `31/10/2026`**.
   * Identificação de **45 organizações financeiras** afetadas no período, revelando predominância de campanhas de *ransomware* e exfiltração de dados.
2. **Investigação Forense de Caso Real:**
   * Análise detalhada do incidente envolvendo a *H2 Financiamento Ltda.* (Brasil), atribuído ao grupo **INC Ransom**, validando vetor de ataque, status de vazamento (*Observed*) e evidências técnicas.
3. **Mapeamento Individual de Threat Actors:**
   * Criação de camadas individuais no ATT&CK Navigator para os principais grupos identificados no recorte regional/setorial: **`INC Ransom`**, **`AKIRA`**, **`QILIN`** e **`THE GENTLEMEN`**.
4. **Consolidação de Heatmap de Ameaças:**
   * Cruzamento e sobreposição das camadas dos adversários (`HEATMAP-VALORIS-UPDATE`) para identificar as técnicas estatisticamente mais recorrentes entre os grupos que miram o setor financeiro.
5. **Gap Analysis (`VC-DETECT`):**
   * Confronto direto entre a camada interna da Valoris (`Valoris Corp`) e o *heatmap* dos adversários, ajustando o gradiente de visualização (`Low value: 1` até `High value: 3`) para evidenciar técnicas simultaneamente exploradas pelos atacantes e vulneráveis internamente.

> 🖼️ **Visualização da Matriz Final (`VC-DETECT`):**  
> *Para explorar interativamente, importe o arquivo `valoris_corp.json` no [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).*  
> `![Matriz de Gap Analysis VC-DETECT](./assets/vc_detect_matrix.png)`

Para visualizar, editar ou gerar/atualizar os arquivos JSON de camadas usados no projeto:

1. Acesse o **MITRE ATT&CK Navigator** (web ou instância local).
2. Clique em **Open Existing Layer** (ou na opção de carregar camada/arquivo `.json`).
3. Selecione e adicione o arquivo JSON desejado da pasta `layers/` (ex.: `valoris_corp_2.json`, `heatmap_valoris.json`, `valoris-detect.json`, `akira.json`, `inc_ransom.json`, `qilin.json`, `the_gentlemen.json` ou `Bear_APT.json`).
4. Após realizar alterações ou análises visuais no Navigator, exporte novamente o arquivo `.json` para a pasta `layers/` antes de rodar os scripts de validação e grafo.
---

## 🕸️ 5. O Que Foi Realizado: Etapa 2 — Modelagem com Teoria dos Grafos

Para ir além da visão matricial estática e analisar **como os ataques encadeiam etapas ao longo da Kill Chain**, foi desenvolvido um pipeline em **Python** (`scripts/attack_graph.py`) utilizando **`NetworkX`** e **`Matplotlib`**.

### Como o Modelo de Grafos Funciona
* **Grafo Direcionado e Ponderado $G = (V, E)$:**
  * **Nós de Threat Actors (`[TA]`):** Representam `INC Ransom`, `AKIRA`, `QILIN` e `THE GENTLEMEN`, conectados diretamente às técnicas que cada grupo utiliza.
  * **Nós de Técnicas ATT&CK:** Identificados pelo **nome legível da técnica** e sua respectiva tática (ex.: *Valid Accounts*, *Command and Scripting Interpreter*, *Remote Services*, *Steal Web Session Cookie*).
  * **Arestas e Pesos de Resistência:** As conexões entre etapas consecutivas da cadeia de ataque recebem pesos derivados inversamente do score de maturidade da Valoris:
    * **Score 1 (Ponto Cego)** $\rightarrow$ **Peso `1`** (resistência mínima)
    * **Score 2 (Oportunidade de Melhoria)** $\rightarrow$ **Peso `5`** (resistência moderada)
    * **Score 3 (Bloqueado)** $\rightarrow$ **Peso `100`** (barreira defensiva alta)

### Principais Resultados Extraídos do Grafo
1. **Sobreposição de Threat Actors (Intersecção de Ameaças):**
   * **3 grupos (`INC Ransom`, `AKIRA`, `THE GENTLEMEN`):** Compartilham *Remote Services* (`T1021` — Score 2) e *Valid Accounts* (`T1078` — Score 1).
   * **3 grupos (`INC Ransom`, `AKIRA`, `QILIN`):** Compartilham *Data Encrypted for Impact* (`T1486` — Score 3, já mitigado por controles anti-ransomware).
   * **2 grupos (`INC Ransom`, `QILIN`):** Compartilham *Phishing* (`T1566` — Score 1) e *Command and Scripting Interpreter* (`T1059` — Score 1).
   * **2 grupos (`INC Ransom`, `AKIRA`):** Compartilham *OS Credential Dumping* (`T1003` — Score 2).
2. **Centralidade de Intermediação (*Betweenness Centrality*):**
   * Identificou os nós que atuam como principais pontes estruturais entre rotas de ataque na rede: *File and Directory Permissions Modification* (`T1222`), *Valid Accounts* (`T1078`), *Account Discovery* (`T1087`), *Steal Web Session Cookie* (`T1539`), *Command and Scripting Interpreter* (`T1059`) e *Remote Services* (`T1021`).
3. **Análise de Caminho de Menor Resistência (Algoritmo de Dijkstra):**
   * Calculou a trajetória de menor custo defensivo acumulado desde um *threat actor* específico (`[TA] INC Ransom`) até uma técnica de impacto, evidenciando como falhas em controle de sessão, movimentação lateral e exfiltração reduzem o esforço necessário para comprometer o ambiente. *(Nota metodológica: como o grafo conecta todas as técnicas de uma tática à tática seguinte, o custo calculado representa a menor resistência estrutural dentro do modelo).*

> 🖼️ **Visualização do Grafo de Ameaças e Maturidade:**  
> `![Grafo de Ameaças Valoris Corp](./valoris_project/attack_graph.png)`

---

## 🚀 6. Roadmap de Remediação Priorizado

Com base no cruzamento entre **recorrência dos Threat Actors**, **scores internos (1 e 2)** e **centralidade no grafo**, as ações defensivas foram priorizadas em três ondas:

* **Prioridade 1 — Hardening de Identidade e Sessão (`T1078`, `T1539`, `T1566`):**
  * Implantação de autenticação multifator resistente a phishing (FIDO2/WebAuthn), detecção de *Impossible Travel* em VPN/Cloud e proteção contra roubo de cookies de sessão em navegadores corporativos.
* **Prioridade 2 — Engenharia de Detecção e Visibilidade (`T1059`, `T1021`, `T1222`):**
  * Criação de regras de correlação no SIEM para scripts PowerShell ofuscados, restrição contextual de serviços remotos (SMB/RDP) e monitoramento de integridade de arquivos/permissões (FIM).
* **Prioridade 3 — Cobertura em Cloud & Supply Chain (`T1195`, `T1053`, `T1048`):**
  * Análise de dependências (SCA) em pipelines CI/CD, expansão de agentes EDR para instâncias Linux na AWS e inspeção de tráfego DNS para bloqueio de exfiltração por tunelamento.

---

## 📁 7. Estrutura do Repositório

```text
valoris-threat-simulation/
├── README.md                        # Documentação executiva e técnica completa do projeto
├── METODOLOGIA_ANALISE.md           # Passo a passo detalhado da investigação CTI e Gap Analysis
├── valoris_corp.json                # Camada de maturidade da Valoris para o ATT&CK Navigator
├── scripts/
│   └── attack_graph.py              # Script Python (NetworkX + Matplotlib) para análise em grafos
├── valoris_project/
│   └── attack_graph.png             # Grafo gerado com Threat Actors e nomes das técnicas
└── assets/
    └── ...                          # Capturas de tela do VenariX e do ATT&CK Navigator
```

---

## ⚙️ 8. Como Executar o Script de Grafos Localmente

1. Certifique-se de ter o **Python 3.10+** instalado.
2. Instale as dependências necessárias:
   ```bash
   pip install networkx matplotlib
   ```
3. Execute o script de análise:
   ```bash
   python scripts/attack_graph.py
   ```
4. O script criará automaticamente (caso não exista) o diretório `valoris_project/`, lerá o `valoris_corp.json`, exibirá no terminal as métricas de sobreposição, centralidade e caminho mínimo (Dijkstra) e exportará a imagem atualizada em `valoris_project/attack_graph.png`.

---

*Projeto desenvolvido para demonstração prática de Cyber Threat Intelligence, Engenharia de Detecção, Gestão de Riscos e Modelagem de Caminhos de Ataque.*
