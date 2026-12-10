"""Gera um .env com três chaves aleatórias e independentes (nunca reutilize chaves entre ambientes).

Uso: python scripts/generate_env.py [--debug] [--hosts api.exemplo.com]
"""

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug", action="store_true", help="ambiente de desenvolvimento local")
    parser.add_argument("--hosts", default="localhost,127.0.0.1")
    parser.add_argument("--force", action="store_true", help="sobrescrever um .env existente")
    args = parser.parse_args()

    target = ROOT / ".env"
    if target.exists() and not args.force:
        print(".env já existe. Use --force para substituir (as sessões e a auditoria dependem das chaves atuais).")
        return 1
    lines = [
        f"{name}={secrets.token_urlsafe(64)}" for name in ("DJANGO_SECRET_KEY", "JWT_SIGNING_KEY", "AUDIT_HMAC_KEY")
    ]
    lines += [f"DJANGO_DEBUG={'true' if args.debug else 'false'}", f"DJANGO_ALLOWED_HOSTS={args.hosts}"]
    if args.debug:
        lines.append("SECURE_SSL_REDIRECT=false")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    target.chmod(0o600)
    print(f".env criado em {target} (permissão 600).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
