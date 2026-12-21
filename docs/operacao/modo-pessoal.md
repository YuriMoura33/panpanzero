# Modo pessoal: VirusTotal e AbuseIPDB

O modo pessoal soma o VirusTotal e o AbuseIPDB à página **Analisar indicador**, só para o dono da instalação, logado com 2FA. Decisão: [ADR 0010](../adr/0010-modo-pessoal.md).

## 1. Criar as chaves (com a sua conta)

- **VirusTotal:** crie uma conta gratuita em virustotal.com e copie a chave da API que aparece na sua conta. A API pública permite 4 consultas por minuto e 500 por dia, só para uso não comercial.
- **AbuseIPDB:** crie uma conta gratuita (plano Individual) em abuseipdb.com e gere uma chave de API na sua conta. O plano gratuito permite 1.000 consultas por dia, só para projetos pessoais não comerciais.

Uma conta por pessoa: os dois serviços proíbem criar várias contas para somar cota.

## 2. Configurar no servidor

No `deploy/.env` do servidor:

```
PANPAN_VIRUSTOTAL_CHAVE=<sua chave do VirusTotal>
PANPAN_ABUSEIPDB_CHAVE=<sua chave do AbuseIPDB>
```

Depois reinicie a API (`docker compose up -d api`). Guarde uma cópia das chaves no seu gerenciador de senhas. **Nunca** coloque as chaves no repositório, em issue, em PR ou em chat.

## 3. Usar

Entre como dono e abra **Analisar indicador**. Aparece o aviso "Modo pessoal" e, em cada consulta, os cartões do VirusTotal e do AbuseIPDB. Quem receber o link da consulta vê só as fontes públicas.

## 4. Trocar ou revogar uma chave

Gere uma nova chave no serviço, troque no `.env`, reinicie a API e revogue a antiga no serviço. Se uma chave vazar, revogue primeiro.
