"""Administração pela linha de comando, para quem tem acesso ao servidor.

Uso:
    panpanzero-admin criar-dono voce@exemplo.com
    panpanzero-admin redefinir-acesso voce@exemplo.com

Os comandos imprimem um link de uso único. Abra-o no navegador para criar a senha e,
no caso do dono, ativar a verificação em duas etapas. Nenhuma senha passa pelo terminal.
"""

import argparse
import sys

from panpanzero import contas
from panpanzero.db import fabrica_sessoes


def main(argv: list[str] | None = None) -> int:
    comum = argparse.ArgumentParser(add_help=False)
    comum.add_argument("email")
    comum.add_argument(
        "--site",
        default="http://localhost:5173",
        help="endereço público do site, para montar o link (padrão: %(default)s)",
    )
    parser = argparse.ArgumentParser(description="Administração do Pan-Pan Zero.")
    sub = parser.add_subparsers(dest="comando", required=True)
    sub.add_parser(
        "criar-dono", parents=[comum], help="convite de uso único para uma conta de dono"
    )
    sub.add_parser(
        "redefinir-acesso",
        parents=[comum],
        help="link para criar senha nova (também desativa o 2FA)",
    )
    args = parser.parse_args(argv)

    with fabrica_sessoes()() as sessao:
        try:
            if args.comando == "criar-dono":
                token = contas.criar_convite(sessao, args.email, papel="dono")
                validade = "7 dias"
            else:
                token = contas.criar_convite(sessao, args.email, tipo="redefinicao")
                validade = "24 horas"
        except contas.ContaError as erro:
            print(f"Erro: {erro.mensagem}", file=sys.stderr)
            return 1
        sessao.commit()
    print(f"Link de uso único (vale {validade}). Não compartilhe:")
    print(f"{args.site.rstrip('/')}/convite/{token}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
