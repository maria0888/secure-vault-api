# Secure Vault API

![status](https://img.shields.io/badge/status-em%20desenvolvimento-orange)
![python](https://img.shields.io/badge/python-3.12-blue)
![crypto](https://img.shields.io/badge/AES--256--GCM-envelope%20encryption-informational)
![licença](https://img.shields.io/badge/licença-MIT-lightgrey)

Backend para guardar arquivos sensíveis (planilhas com CPF, contratos, relatórios) com **criptografia em envelope AES-256-GCM**, **bloqueio após 3 senhas erradas** e **crypto-shredding**: quando o limite estoura, as chaves são destruídas e o conteúdo vira ruído irrecuperável, mesmo para quem descobrir a senha depois.

Nasceu de um problema real: liberar um relatório só para o administrador, por senha, e garantir que tentativas de força bruta terminem com os dados inutilizados, e não expostos.

## Como funciona

```
senha do administrador
        │  scrypt (N=2^15, r=8, p=1, salt aleatório)
        ▼
   KEK (chave mestra) ── nunca vai para o disco; vive só na sessão
        │  AES-256-GCM
        ▼
   DEK por arquivo (aleatória, 256 bits)  ──►  keys/<id>.key
        │  AES-256-GCM  (AAD = id do arquivo)
        ▼
   conteúdo cifrado                       ──►  blobs/<id>.bin
```

| Decisão | Por quê |
|---|---|
| Uma chave por arquivo (DEK) | Vazamento de uma chave não expõe os outros arquivos; destruir chaves é rápido |
| AES-256-GCM | Cifra autenticada: qualquer byte alterado é detectado na leitura |
| AAD com o id do arquivo | Impede trocar o blob de um arquivo pelo de outro |
| scrypt | Derivação de chave cara em memória, o que encarece a força bruta |
| Verificador por HMAC | Confere a senha sem guardar a senha nem um hash dela reaproveitável |
| Índice de nomes cifrado | Nem os nomes dos arquivos aparecem no disco |
| Crypto-shredding | Apagar um arquivo grande com segurança é difícil; destruir 60 bytes de chave é instantâneo e definitivo |
| Auditoria com hash encadeado | Editar, apagar ou reordenar um evento quebra a cadeia e é detectado |

## Ciclo de vida

1. `POST /setup` cria o cofre (senha com pelo menos 12 caracteres).
2. `POST /session` troca a senha por um token de 10 minutos.
3. `POST /files` cifra e guarda o arquivo; `GET /files/{id}` decifra e devolve.
4. Senha errada: a API responde quantas tentativas restam.
5. Terceira senha errada: as chaves são sobrescritas com bytes aleatórios e apagadas, todas as sessões caem e o cofre passa a responder `423 Locked`.

## Rodando

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn vault.api:app --reload
# documentação interativa em http://127.0.0.1:8000/docs
```

```bash
curl -X POST localhost:8000/setup   -H 'Content-Type: application/json' -d '{"password":"uma senha bem longa"}'
TOKEN=$(curl -s -X POST localhost:8000/session -H 'Content-Type: application/json' -d '{"password":"uma senha bem longa"}' | jq -r .token)
curl -X POST localhost:8000/files -H "Authorization: Bearer $TOKEN" -F file=@relatorio.pdf
```

## Testes

```bash
pytest -q
```

Cobrem: ida e volta da cifra, detecção de adulteração, AAD, dados cifrados em repouso, contagem regressiva de tentativas, destruição das chaves, cofre inutilizável depois da destruição e adulteração da trilha de auditoria.

## Estrutura

```
vault/
  crypto.py   primitivas: scrypt, AES-256-GCM, verificador da senha
  store.py    cofre em disco: acesso, bloqueio e crypto-shredding
  audit.py    trilha de auditoria encadeada por hash
  api.py      API HTTP (FastAPI)
tests/        testes automatizados
docs/         modelo de ameaças
```

## Roteiro

- [x] Criptografia em envelope com AES-256-GCM
- [x] Bloqueio por tentativas e crypto-shredding
- [x] Auditoria à prova de adulteração
- [ ] Integração com bot do Telegram para liberar o relatório ao administrador
- [ ] Argon2id como alternativa ao scrypt
- [ ] Rotação da chave mestra sem recifrar os arquivos
- [ ] Armazenamento da KEK em HSM ou TPM
- [ ] Rate limit por IP e alerta em tempo real

## Limitações conhecidas

- A sobrescrita do arquivo de chave não garante apagamento físico em SSDs (wear leveling). Por isso a segurança depende de a chave nunca ter sido gravada sem cifra, o que este projeto garante.
- Sessões ficam em memória: reiniciar a API derruba todas.

## Licença

MIT
