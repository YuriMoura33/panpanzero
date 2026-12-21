# ADR 0013: Publicação na Oracle Cloud com OpenTofu, GHCR e Caddy

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33
- **Relacionadas:** [ADR 0003](0003-stack-e-portabilidade.md), [ADR 0012](0012-alertas-por-email.md)

## Contexto

O código está pronto para ir ao ar na Oracle Cloud Always Free, como previsto na ADR 0003, sem perder a portabilidade. O dono decidiu: infraestrutura em OpenTofu, imagens publicadas pela CI no GHCR, atualização disparada por ele e `panpanzero.com.br` como endereço principal.

Fatos conferidos na documentação da Oracle em 2026-12-21:
- A VM `VM.Standard.A1.Flex` tem 2 OCPU e 12 GB no total e precisa ficar na região inicial da conta.
- São 200 GB de disco no total, 10 TB de saída por mês e até 2 VCNs.
- Uma instância é considerada ociosa se, em 7 dias, ficar abaixo de 20% em CPU (percentil 95), em rede e, no A1, em memória.

## Decisão

1. **OpenTofu** (licença MPL) em `deploy/oci/`: rede, gateway, firewall, sub-rede e uma VM ARM de 2 OCPU e 12 GB com Ubuntu. O estado fica só na máquina do dono, fora do repositório. O SSH só aceita o IP do dono; as portas 80 e 443 ficam abertas para todos.
2. **cloud-init** prepara a VM no primeiro boot:
   - Docker e atualizações de segurança automáticas;
   - SSH só com chave;
   - limite de tamanho nos logs;
   - liberação das portas 80 e 443 no iptables da imagem;
   - clone do repositório em `/opt/panpanzero`.
3. **Imagens no GHCR:** depois que a CI passa na `main`, o workflow `imagens.yml` monta cada arquitetura em máquina nativa, junta amd64 e arm64 numa só imagem com as tags `sha-xxxxxxx` e `main`, e grava o atestado de origem (`actions/attest`).
4. **Atualização manual:** o revisor roda `deploy/producao/atualizar.sh sha-xxxxxxx` no servidor. O script troca o código para o mesmo commit das imagens e sobe os contêineres. Nenhuma chave do servidor fica no GitHub.
5. **Caddy** na rede do host, com HTTPS automático:
   - certificados só do Let's Encrypt, para casar com o registro CAA;
   - cabeçalhos de segurança (HSTS, nosniff, DENY de frame);
   - `/v1/*` vai para a API (exigência da ADR 0012) e o resto para o site;
   - `www` e `panpanzero.com` redirecionam para `panpanzero.com.br`.
6. **O coletor recebe as mesmas variáveis da API.** Ele envia os alertas e precisa do SMTP, da URL do site e da chave do servidor. Isso corrige uma omissão do PR #13.

## Consequências

- **Portabilidade:** trocar de nuvem é trocar só `deploy/oci/`. O servidor é um Ubuntu com Docker; o compose, o Caddyfile e as imagens servem em qualquer VM ARM ou x86.
- **Recuperação de VM ociosa:** o Pan-Pan Zero usa pouca CPU, então a VM pode cair na regra de ociosidade da Oracle. A documentação diz que, ao migrar para Pay As You Go, os recursos Always Free continuam sem cobrança. Ela não diz se a regra de ociosidade deixa de valer. A decisão fica com o dono.
- **Backup do banco** ainda não existe. É o próximo passo depois da publicação.
- **Pacotes privados por padrão:** o GHCR cria os pacotes como privados. O dono torna os dois públicos uma vez, depois da primeira publicação.
- **Imagem do sistema:** não confirmei na documentação da Oracle a lista exata de versões do Ubuntu para ARM, nem as regras de iptables que vêm na imagem. O guia manda conferir as duas coisas na primeira execução.
