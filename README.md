# Agência 360 — backend

API REST em JSON para gerenciar a equipe de **uma** agência de publicidade.
Python 3.12+ · Django · Django REST Framework · SQLite · JWT · Argon2.

## Subir localmente

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/generate_env.py --debug          # cria .env com 3 chaves aleatórias
python manage.py migrate
python manage.py bootstrap_agency --agency-name "Minha Agência" \
    --owner-email dona@exemplo.com --owner-name "Nome da Dona"   # pede a senha sem eco
python manage.py runserver
```

O `bootstrap_agency` só funciona uma vez. Depois dele, ninguém entra sem convite.

## Verificar

```bash
pytest                                   # testes (inclui concorrência e HTTP real)
ruff check . && bandit -r apps config -c pyproject.toml
pip-audit -r requirements.txt
python manage.py check --deploy          # com as variáveis de produção
python manage.py verify_audit            # confere a cadeia de integridade da auditoria
python manage.py cleanup_tokens          # remove credenciais vencidas (pode ir para o cron)
```

## Endpoints (`/api/v1`)

| Método | Rota | Quem |
|---|---|---|
| POST | `auth/login`, `auth/refresh` | público (com limite de requisições) |
| POST | `auth/password-reset`, `auth/password-reset/confirm` | público |
| POST | `invitations/accept` | público (código do convite) |
| POST | `auth/logout` · GET `auth/me` | membro |
| GET | `agency`, `dashboard`, `members` | membro |
| PATCH | `agency` | proprietário, administrador |
| PATCH | `members/<id>` (papel) | proprietário, administrador (só abaixo do próprio papel) |
| DELETE | `members/<id>` | gestor remove quem está abaixo; qualquer membro sai (o próprio id) |
| GET, POST | `invitations` · DELETE `invitations/<id>` | proprietário, administrador |
| GET | `audit-logs` | proprietário, administrador (somente leitura) |

Envie `Authorization: Bearer <access_token>`. Erros sempre no formato `{"error": {"code", "message", "fields"}}`.

## Limites conhecidos

- Os limites de requisição usam cache em memória: valem por processo. Com vários processos, use um cache compartilhado.
- Tarefas em segundo plano (e-mail, código de redefinição) rodam em threads; se o processo cair no meio, o envio se perde e a pessoa pede de novo.
- O `runserver` é só para desenvolvimento; em produção use um servidor WSGI atrás de HTTPS.
