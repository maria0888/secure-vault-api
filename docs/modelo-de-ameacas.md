# Modelo de ameaças

| Ameaça | Mitigação | Risco residual |
|---|---|---|
| Roubo do disco ou backup | Tudo cifrado em repouso, inclusive nomes | Senha fraca: exigimos 12+ caracteres e scrypt |
| Força bruta pela API | 3 tentativas e crypto-shredding | Negação de serviço intencional (alguém erra 3 vezes de propósito) |
| Força bruta offline no meta.json | scrypt com custo de memória | Senhas curtas continuam vulneráveis |
| Adulteração de arquivo cifrado | AES-GCM autentica cada blob | Nenhum |
| Troca de blobs entre arquivos | AAD amarra o blob ao id | Nenhum |
| Apagar rastros na auditoria | Hash encadeado | Quem tiver acesso de escrita pode truncar o fim do log; enviar o último hash para fora resolve |
| Roubo do token de sessão | Token aleatório de 256 bits, expira em 10 min | Uso dentro da janela; usar HTTPS |
