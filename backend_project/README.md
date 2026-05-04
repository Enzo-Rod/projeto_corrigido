# SecureWatch — Backend Spring Boot

API REST de análise de segurança web. Integra com o frontend SecureWatch para
realizar verificações reais de HTTPS, security headers e portas abertas.

---

## Pré-requisitos

| Ferramenta | Versão mínima |
|------------|---------------|
| Java (JDK) | 17+           |
| MySQL      | 8.0+          |
| IntelliJ IDEA | 2023.1+    |
| Gradle     | (incluído via wrapper) |

---

## Configuração do Banco de Dados

1. Abra o MySQL Workbench ou terminal:

```sql
CREATE DATABASE securewatch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'securewatch'@'localhost' IDENTIFIED BY 'suasenha';
GRANT ALL PRIVILEGES ON securewatch.* TO 'securewatch'@'localhost';
FLUSH PRIVILEGES;
```

2. Edite `src/main/resources/application.properties`:

```properties
spring.datasource.url=jdbc:mysql://localhost:3306/securewatch?...
spring.datasource.username=securewatch
spring.datasource.password=suasenha
```

> **Nota:** O Hibernate criará as tabelas automaticamente na primeira execução (`ddl-auto=update`).

---

## Abrindo no IntelliJ IDEA

1. **File → Open** → selecione a pasta `backand/`
2. O IntelliJ detectará automaticamente o projeto Gradle
3. Aguarde o download das dependências (barra de progresso no rodapé)
4. Clique em **"Trust Project"** se solicitado
5. Vá em **File → Project Structure → SDK** e selecione Java 17+

### Executar o projeto

- Abra `SegurancaApplication.java`
- Clique no ícone ▶ ao lado do método `main`
- Ou use o painel Gradle: `Tasks → application → bootRun`

---

## Endpoints da API

| Método | URL | Descrição |
|--------|-----|-----------|
| `GET`  | `/api/health` | Verifica se a API está online |
| `POST` | `/api/scan` | Inicia análise de segurança |
| `GET`  | `/api/history` | Lista todas as análises salvas |
| `DELETE` | `/api/history/{id}` | Remove uma entrada do histórico |

### Exemplo de requisição

```bash
curl -X POST http://localhost:8080/api/scan \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

### Exemplo de resposta

```json
{
  "id": 1,
  "domain": "example.com",
  "scanDate": "03/05/2026 14:32:01",
  "score": 62,
  "https": {
    "ok": true,
    "label": "TLS 1.3",
    "detail": "Certificado detectado · Emissor: Let's Encrypt"
  },
  "headers": {
    "present": ["X-Content-Type-Options", "X-Frame-Options"],
    "missing": ["Content-Security-Policy", "Strict-Transport-Security"]
  },
  "vulnerabilities": [
    {
      "id": "hsts-missing",
      "severity": "critical",
      "title": "HSTS não configurado",
      "description": "...",
      "fix": { "explanation": "...", "steps": ["..."] }
    }
  ]
}
```

---

## Integrar com o Frontend

1. Substitua o arquivo `frontend/JS/app.js` pelo arquivo `frontend_app_atualizado.js`
2. Certifique-se que a constante `API_BASE` aponta para `http://localhost:8080/api`
3. **Remova** a tag `<script src="js/fakeScanner.js">` do `index.html` (não é mais necessária)
4. Abra o `index.html` no navegador com o backend rodando

> O backend já configura CORS para permitir qualquer origem em desenvolvimento.

---

## Estrutura do Projeto

```
backand/
├── build.gradle
├── settings.gradle
└── src/
    └── main/
        ├── java/com/site/seguranca/
        │   ├── SegurancaApplication.java    ← Ponto de entrada
        │   ├── config/
        │   │   └── WebConfig.java           ← Configuração CORS
        │   ├── controller/
        │   │   ├── ScanController.java      ← Endpoints REST
        │   │   └── GlobalExceptionHandler.java
        │   ├── dto/
        │   │   ├── ScanRequestDTO.java      ← Input do scan
        │   │   ├── ScanResponseDTO.java     ← Output do scan
        │   │   └── HistoryItemDTO.java      ← Item de histórico
        │   ├── model/
        │   │   └── ScanHistory.java         ← Entidade JPA
        │   ├── repository/
        │   │   └── ScanHistoryRepository.java
        │   └── service/
        │       ├── ScanService.java         ← Orquestração do scan
        │       └── SecurityAnalyzer.java    ← Verificações de segurança
        └── resources/
            └── application.properties
```

---

## Verificações realizadas pelo Scanner

| Verificação | Descrição |
|-------------|-----------|
| **HTTPS/TLS** | Conecta via HTTPS e detecta versão do protocolo (TLS 1.0–1.3) |
| **Security Headers** | Verifica 7 headers de segurança na resposta HTTP |
| **Servidor/CMS** | Detecta via headers `Server`, `X-Powered-By`, `X-Generator` |
| **Portas abertas** | Testa 12 portas comuns (21, 22, 80, 443, 3306, etc.) |
| **Score 0-100** | Calculado com base em HTTPS, headers ausentes e vulnerabilidades |
