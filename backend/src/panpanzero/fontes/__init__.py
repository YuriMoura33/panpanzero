"""Registro das fontes de dados disponíveis.

Para adicionar uma fonte: verifique os termos, registre em docs/fontes/README.md,
crie o módulo com o manifesto e inclua a classe aqui.
"""

from panpanzero.fontes.base import Fonte, Manifesto, ResultadoColeta
from panpanzero.fontes.cisa_kev import CisaKev
from panpanzero.fontes.cisa_vulnrichment import CisaVulnrichment

FONTES: dict[str, Fonte] = {fonte.manifesto.id: fonte for fonte in (CisaKev(), CisaVulnrichment())}
# A ordem importa em --todas: o Vulnrichment consulta as CVEs que o KEV acabou de gravar.

__all__ = ["FONTES", "Fonte", "Manifesto", "ResultadoColeta"]
