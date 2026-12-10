"""Parser JSON que transforma JSON patológico em 400, nunca em 500."""

from rest_framework.exceptions import ParseError
from rest_framework.parsers import JSONParser


class SafeJSONParser(JSONParser):
    def parse(self, stream, media_type=None, parser_context=None):
        try:
            return super().parse(stream, media_type, parser_context)
        except RecursionError as exc:
            # Aninhamento profundo ([[[[...]]]]) esgota a pilha do decodificador.
            raise ParseError("JSON aninhado demais.") from exc
