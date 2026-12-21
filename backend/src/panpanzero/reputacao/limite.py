"""Limite local de consultas, para não estourar a cota gratuita das fontes pessoais.

Fica em memória: reiniciar a API zera a contagem. A cota real é controlada pela fonte,
que responde 429 quando ela acaba; este limite só evita chegar lá à toa.
"""

import threading
import time
from collections import deque
from datetime import UTC, datetime


class LimiteDeCota:
    def __init__(self, por_minuto: int | None, por_dia: int) -> None:
        self.por_minuto = por_minuto
        self.por_dia = por_dia
        self._minuto: deque[float] = deque()
        self._dia = ""
        self._usadas_no_dia = 0
        self._trava = threading.Lock()

    def reservar(self) -> str | None:
        """Reserva uma consulta. Devolve None se pode consultar, ou o motivo da recusa."""
        with self._trava:
            agora = time.monotonic()
            hoje = datetime.now(UTC).date().isoformat()  # as cotas zeram à meia-noite UTC
            if hoje != self._dia:
                self._dia, self._usadas_no_dia = hoje, 0
            if self._usadas_no_dia >= self.por_dia:
                return f"Cota diária de {self.por_dia} consultas atingida (zera à meia-noite UTC)."
            if self.por_minuto is not None:
                while self._minuto and agora - self._minuto[0] >= 60:
                    self._minuto.popleft()
                if len(self._minuto) >= self.por_minuto:
                    return (
                        f"Limite de {self.por_minuto} consultas por minuto atingido. "
                        "Tente de novo em um minuto."
                    )
                self._minuto.append(agora)
            self._usadas_no_dia += 1
            return None

    def limpar(self) -> None:
        with self._trava:
            self._minuto.clear()
            self._dia, self._usadas_no_dia = "", 0
